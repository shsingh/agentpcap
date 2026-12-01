// The tap's own ringbuffer consumer (ADR-0013, issue #127): the tap
// owns the consumer position and never advances past a zero-length
// header. The ring wake face on this host renders the first commit
// after a consumer catch-up as a zero-length ghost record; the aya
// consumer's empty-data face then advances the slot boundary by 8
// bytes, and the reader's later slot reads land mid-record (the
// permanently mis-read boundary the raw-mmap receipts on issue #127
// carried). Our defense: a ghost header answers nothing and never
// moves the boundary — the slot is re-read on the next drain cycle
// until the record's own length surfaces through it.
//
// Layout, per kernel/bpf/ringbuf.c (the same layout aya maps):
// page 0 = consumer_pos (r/w, ours), page 1 = producer_pos (r/o),
// pages 2.. = the data, mapped twice. Record header = u32 len with
// BPF_RINGBUF_BUSY_BIT (1 << 30) and BPF_RINGBUF_DISCARD_BIT (1 << 31),
// payload starts at +8.

use std::io;
use std::os::fd::RawFd;
use std::sync::atomic::{AtomicU32, AtomicUsize, Ordering};

const HDR_SZ: usize = 8;
const BUSY_BIT: u32 = 1 << 31;
const DISCARD_BIT: u32 = 1 << 30;

pub struct RawRing {
    fd: RawFd,
    data_bytes: usize,
    consumer: usize,
    consumer_map: *mut u8, // page 0, read-write (ours)
    page: *mut u8,         // page 1..: producer_pos + the data (read-only)
    page_size: usize,
}

unsafe impl Send for RawRing {}

impl RawRing {
    /// Maps the ring through its map fd. The consumer page maps
    /// read-write (ours); the producer page and the data map
    /// read-only (the kernel's own face). The caller keeps the map's
    /// MapData alive for this handle's whole life.
    pub unsafe fn open(fd: RawFd, data_bytes: usize) -> io::Result<RawRing> {
        let page = libc::sysconf(libc::_SC_PAGESIZE).max(0) as usize;
        let consumer_map = libc::mmap(
            std::ptr::null_mut(),
            page,
            libc::PROT_READ | libc::PROT_WRITE,
            libc::MAP_SHARED,
            fd,
            0,
        );
        if consumer_map == libc::MAP_FAILED {
            return Err(io::Error::last_os_error());
        }
        let pg = libc::mmap(
            std::ptr::null_mut(),
            page + 2 * data_bytes,
            libc::PROT_READ,
            libc::MAP_SHARED,
            fd,
            page as libc::off_t,
        );
        if pg == libc::MAP_FAILED {
            libc::munmap(consumer_map, page);
            return Err(io::Error::last_os_error());
        }
        Ok(RawRing {
            fd,
            data_bytes,
            consumer: 0,
            consumer_map: consumer_map as *mut u8,
            page: pg as *mut u8,
            page_size: page,
        })
    }

    pub fn as_raw_fd(&self) -> RawFd {
        self.fd
    }

    fn consumer_ptr(&self) -> *const AtomicUsize {
        self.consumer_map as *const AtomicUsize
    }

    fn producer_ptr(&self) -> *const AtomicUsize {
        self.page as *const AtomicUsize
    }

    fn data_ptr(&self) -> *const u8 {
        self.page.wrapping_add(self.page_size) as *const u8
    }

    /// Copies one committed sample into `out` and advances the
    /// consumer. Returns false when nothing readable rides. The loop's
    /// interior consumed faces ride honestly: a discarded record
    /// advances and re-reads (the `out` byte stays the caller's), a
    /// ghost header never advances the boundary (the defense this
    /// module exists for).
    pub fn pop(&mut self, out: &mut [u8]) -> bool {
        let consumer = self.consumer_ptr();
        let producer = self.producer_ptr();
        let data = self.data_ptr();
        loop {
            let cur = unsafe { consumer.as_ref().unwrap() }.load(Ordering::SeqCst);
            let tail = unsafe { producer.as_ref().unwrap() }.load(Ordering::Acquire);
            if cur == tail {
                return false;
            }
            let mask = self.data_bytes - 1;
            let off = cur & mask;
            let hdr = unsafe {
                data.add(off)
                    .cast::<AtomicU32>()
                    .as_ref()
                    .unwrap()
                    .load(Ordering::Acquire)
            };
            if hdr & BUSY_BIT != 0 {
                // not committed yet: never advance, never touch the tail
                return false;
            }
            let len = (hdr & !BUSY_BIT & !DISCARD_BIT) as usize;
            if hdr == 0 {
                // the ghost face: an empty header cannot be trusted to
                // name a slot boundary — re-read on the next cycle until
                // the record's own length surfaces.
                return false;
            }
            if hdr & DISCARD_BIT != 0 {
                // the producer discarded it: consume and answer nothing;
                // the read-only byte array keeps its prior content.
                self.consumer = cur + HDR_SZ + len.next_multiple_of(8);
                unsafe { consumer.as_ref().unwrap() }
                    .store(self.consumer, Ordering::SeqCst);
                continue;
            }
            if len < out.len() {
                // a committed payload smaller than the wire record: a
                // ghost's cousin, never a sample — no advance.
                return false;
            }
            let payload =
                unsafe { std::slice::from_raw_parts(data.add(off + HDR_SZ), len) };
            out.copy_from_slice(&payload[..out.len()]);
            self.consumer = cur + HDR_SZ + len.next_multiple_of(8);
            unsafe { consumer.as_ref().unwrap() }.store(self.consumer, Ordering::SeqCst);
            return true;
        }
    }
}

impl Drop for RawRing {
    fn drop(&mut self) {
        unsafe {
            libc::munmap(self.consumer_map as *mut libc::c_void, self.page_size);
            libc::munmap(self.page as *mut libc::c_void, self.page_size + 2 * self.data_bytes);
        }
    }
}
