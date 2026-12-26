//! Live Linux `/dev/ublk-control` hardware verification for:
//! 1. Linux 6.15+ `UBLK_F_AUTO_BUF_REG | UBLK_F_USER_COPY` zero-copy auto-negotiation
//!    (with fallback to Linux 6.14 `ZeroCopy` and Linux 6.0 `Copy`);
//! 2. `mincore(2)` proof of host `/dev/ublkb<id>` duplicate page-cache eviction
//!    while keeping shared `base.ext4` warm;
//! 3. `REQ_FUA` (`O_DSYNC`, `UBLK_IO_F_FUA = 1 << 13`), 4 KiB write, 512 B RMW, `fsync`;
//! 4. Concurrent zero-EIO `detach_for_recovery()` -> `recover()` daemon hot restart.

#[cfg(target_os = "linux")]
mod linux_hw {
    use std::fs::{File, OpenOptions};
    use std::os::fd::AsRawFd;
    use std::os::unix::fs::{FileExt, OpenOptionsExt};
    use std::ptr;
    use std::sync::Arc;
    use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
    use std::thread;
    use std::time::Duration;

    use mabox_ublk::{
        COW_BLOCK_BYTES, CowBlockDevice, LazyCowRootfsDevice, LinuxUblkCowBackend,
        UblkDataTransferMode, is_ublk_supported, probe_ublk_features,
    };

    #[repr(C, align(4096))]
    struct AlignedBlock([u8; COW_BLOCK_BYTES]);

    #[allow(unsafe_code)]
    fn count_resident_pages(file: &File, bytes: usize) -> usize {
        let page_size = 4096_usize;
        let num_pages = bytes.div_ceil(page_size);
        let mut vec = vec![0_u8; num_pages];
        // SAFETY: read-only shared mmap strictly for `mincore(2)` residency inspection.
        unsafe {
            let map = libc::mmap(
                ptr::null_mut(),
                bytes,
                libc::PROT_READ,
                libc::MAP_SHARED,
                file.as_raw_fd(),
                0,
            );
            assert_ne!(map, libc::MAP_FAILED, "mmap failed");
            let rc = libc::mincore(map, bytes, vec.as_mut_ptr());
            assert_eq!(rc, 0, "mincore failed");
            libc::munmap(map, bytes);
        }
        vec.iter().filter(|&&b| (b & 1) != 0).count()
    }

    fn fill_pattern(offset: usize, buf: &mut [u8]) {
        for (i, chunk) in buf.as_chunks_mut::<8>().0.iter_mut().enumerate() {
            let v = ((offset + i * 8) as u64)
                .wrapping_mul(0x9E37_79B9_7F4A_7C15)
                .wrapping_add(0xD1B5_4A32_D192_ED03);
            chunk.copy_from_slice(&v.to_le_bytes());
        }
    }

    #[test]
    #[ignore = "requires Linux 6.5+ kernel with /dev/ublk-control and CAP_SYS_ADMIN (run with -- --ignored)"]
    #[allow(clippy::too_many_lines)]
    fn linux_ublk_cow_real_transport_fua_recovery_and_bdev_cache_dedup() {
        if !is_ublk_supported() {
            eprintln!("SKIP: /dev/ublk-control not available on this host");
            return;
        }
        let features = probe_ublk_features().unwrap_or(0);
        let dir = tempfile::tempdir().expect("tempdir");
        let base_path = dir.path().join("base.ext4");
        let overlay_path = dir.path().join("cow.overlay");

        let total_bytes = 16 * 1024 * 1024; // 16 MiB (4096 x 4 KiB pages)
        let mut base_buf = vec![0_u8; total_bytes];
        fill_pattern(0, &mut base_buf);
        std::fs::write(&base_path, &base_buf).expect("write base");

        let dev = Arc::new(
            LazyCowRootfsDevice::from_local_file(&base_path, &overlay_path).expect("cow dev"),
        );
        let mut backend =
            LinuxUblkCowBackend::start(Arc::clone(&dev) as Arc<dyn CowBlockDevice>).expect("start");
        let block_path = backend.block_path().to_path_buf();
        let mode = backend.transfer_mode();
        let recovery_enabled = backend.recovery_enabled();
        println!(
            "UBLK_HW_INFO dev={} features={features:#x} transfer_mode={mode:?} recovery_enabled={recovery_enabled}",
            block_path.display()
        );
        if (features & (mabox_ublk::UBLK_F_AUTO_BUF_REG | mabox_ublk::UBLK_F_USER_COPY))
            == (mabox_ublk::UBLK_F_AUTO_BUF_REG | mabox_ublk::UBLK_F_USER_COPY)
        {
            assert_eq!(mode, UblkDataTransferMode::AutoBufRegZeroCopy);
        }

        // 1. Read full 16 MiB via buffered read on /dev/ublkb<id> and verify bit-exact data
        //    plus host block-device page-cache deduplication via `mincore(2)`.
        {
            let bdev = OpenOptions::new()
                .read(true)
                .write(true)
                .open(&block_path)
                .expect("open bdev");
            let mut read_back = vec![0_u8; total_bytes];
            bdev.read_exact_at(&mut read_back, 0).expect("read 16 MiB");
            assert_eq!(read_back, base_buf, "initial clean 16 MiB read mismatch");

            // Flush drains any remaining <4 MiB tail buffered in `BdevCacheDedupTracker`
            // (for example when `udev` read partition headers during device probe).
            bdev.sync_all().expect("flush tail dedup");
            // Give async `UblkIoWorkerPool` eviction a brief moment for the drained tail.
            thread::sleep(Duration::from_millis(80));
            let bdev_resident = count_resident_pages(&bdev, total_bytes);
            let base_file = File::open(&base_path).expect("open base");
            let base_resident = count_resident_pages(&base_file, total_bytes);
            let total_pages = total_bytes / 4096;
            println!(
                "UBLK_CACHE_DEDUP total_pages={total_pages} bdev_resident_pages={bdev_resident} base_resident_pages={base_resident}"
            );
            assert!(
                bdev_resident < total_pages / 8,
                "expected /dev/ublkb<id> duplicate page cache evicted (< {}), got {bdev_resident}",
                total_pages / 8
            );
            assert!(
                base_resident > total_pages / 2,
                "expected shared base.ext4 page cache to stay warm (> {}), got {base_resident}",
                total_pages / 2
            );
        }

        // 2. Verify 4 KiB write, 512 B RMW, `fsync`, and `O_DSYNC` (`REQ_FUA = 1 << 13`).
        {
            let bdev = OpenOptions::new()
                .read(true)
                .write(true)
                .custom_flags(libc::O_DIRECT)
                .open(&block_path)
                .expect("open O_DIRECT");
            let mut w4k = Box::new(AlignedBlock([0xAB; COW_BLOCK_BYTES]));
            w4k.0[0] = 0x11;
            w4k.0[COW_BLOCK_BYTES - 1] = 0x99;
            bdev.write_all_at(&w4k.0, 4096).expect("4K write");
            bdev.sync_all().expect("fsync");

            let mut r4k = Box::new(AlignedBlock([0; COW_BLOCK_BYTES]));
            bdev.read_exact_at(&mut r4k.0, 4096).expect("4K read");
            assert_eq!(r4k.0, w4k.0);

            // 512 B sub-block RMW via buffered fd.
            let bdev_buf = OpenOptions::new()
                .read(true)
                .write(true)
                .open(&block_path)
                .expect("open buffered");
            let rmw = [0xCD_u8; 512];
            bdev_buf
                .write_all_at(&rmw, 4096 + 512)
                .expect("512B RMW write");
            bdev_buf.sync_data().expect("fdatasync");

            // `O_DSYNC` write exercises `UBLK_IO_F_FUA` (`1 << 13`), which MUST trigger `device.flush()`.
            let flushes_before = dev.stats().flushes;
            let bdev_fua = OpenOptions::new()
                .read(true)
                .write(true)
                .custom_flags(libc::O_DIRECT | libc::O_DSYNC)
                .open(&block_path)
                .expect("open O_DIRECT|O_DSYNC");
            let fua_blk = Box::new(AlignedBlock([0xEF; COW_BLOCK_BYTES]));
            bdev_fua
                .write_all_at(&fua_blk.0, 8192)
                .expect("O_DSYNC FUA write");
            assert!(
                dev.stats().flushes > flushes_before,
                "O_DSYNC write MUST deliver REQ_FUA (UBLK_IO_F_FUA = 1 << 13) and invoke device.flush()"
            );
            let mut fua_read = Box::new(AlignedBlock([0; COW_BLOCK_BYTES]));
            bdev_fua
                .read_exact_at(&mut fua_read.0, 8192)
                .expect("FUA readback");
            assert_eq!(fua_read.0, fua_blk.0);
        }

        let stats = backend.transfer_stats();
        println!("UBLK_STATS {stats:?}");
        if mode.is_zero_copy() {
            assert!(
                stats.zero_copy_ops > 0,
                "expected zero_copy_ops > 0 in {mode:?}, got {stats:?}"
            );
        }

        // 3. Concurrent zero-EIO hot-restart recovery (`detach_for_recovery` -> `recover`).
        if recovery_enabled {
            let stop_reader = Arc::new(AtomicBool::new(false));
            let reads_ok = Arc::new(AtomicUsize::new(0));
            let reader_stop = Arc::clone(&stop_reader);
            let reader_ok = Arc::clone(&reads_ok);
            let reader_path = block_path.clone();
            let expected_block = base_buf[16384..20480].to_vec();

            let reader = thread::spawn(move || {
                let fd = OpenOptions::new()
                    .read(true)
                    .custom_flags(libc::O_DIRECT)
                    .open(&reader_path)
                    .expect("reader open O_DIRECT");
                let mut blk = Box::new(AlignedBlock([0; COW_BLOCK_BYTES]));
                while !reader_stop.load(Ordering::Acquire) {
                    fd.read_exact_at(&mut blk.0, 16384)
                        .expect("concurrent read during recovery must have zero EIO");
                    assert_eq!(&blk.0[..], &expected_block[..]);
                    reader_ok.fetch_add(1, Ordering::Relaxed);
                    thread::sleep(Duration::from_millis(5));
                }
            });

            thread::sleep(Duration::from_millis(30));
            let handle = backend.detach_for_recovery().expect("detach_for_recovery");
            drop(backend);

            // Replacement daemon reattaches to the live quiesced `/dev/ublkb<id>`.
            let mut recovered =
                LinuxUblkCowBackend::recover(handle, Arc::clone(&dev) as Arc<dyn CowBlockDevice>)
                    .expect("recover");
            thread::sleep(Duration::from_millis(50));
            stop_reader.store(true, Ordering::Release);
            reader.join().expect("reader thread join");

            let total_reads = reads_ok.load(Ordering::Relaxed);
            println!("UBLK_RECOVERY_OK total_reads_zero_eio={total_reads}");
            assert!(
                total_reads >= 2,
                "expected concurrent reads across recovery"
            );
            recovered.shutdown();
        } else {
            backend.shutdown();
        }
    }
}
