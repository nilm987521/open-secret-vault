//! 閒置計時用的時鐘。`Instant`（CLOCK_MONOTONIC）在系統休眠時不前進：筆電闔上睡一晚，
//! agent 會以為只過了幾秒，金鑰與 token 仍然有效。CLOCK_BOOTTIME 包含休眠的時間。

use std::time::Duration;

/// 某個時間點（開機後經過的時間，含休眠）。
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Stamp(Duration);

fn boottime() -> Duration {
    let mut ts = libc::timespec { tv_sec: 0, tv_nsec: 0 };
    // SAFETY: 傳入有效的 timespec 指標。
    let rc = unsafe { libc::clock_gettime(libc::CLOCK_BOOTTIME, &mut ts) };
    assert_eq!(rc, 0, "CLOCK_BOOTTIME is unavailable");
    Duration::new(ts.tv_sec as u64, ts.tv_nsec as u32)
}

impl Stamp {
    pub fn now() -> Self {
        Self(boottime())
    }

    pub fn elapsed(&self) -> Duration {
        self.elapsed_at(Self::now())
    }

    /// 與 `now` 相比經過的時間；時鐘不會倒退，保險起見以 0 為下限。
    pub fn elapsed_at(&self, now: Stamp) -> Duration {
        now.0.saturating_sub(self.0)
    }

    #[cfg(test)]
    pub fn from_secs(s: u64) -> Self {
        Self(Duration::from_secs(s))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn counts_time_that_a_suspend_would_hide() {
        // 休眠 8 小時：monotonic 只前進幾秒，boottime 前進 8 小時。這裡直接以 boottime 的差值驗證計算。
        let before = Stamp::from_secs(1_000);
        let after_resume = Stamp::from_secs(1_000 + 8 * 3600);
        assert_eq!(before.elapsed_at(after_resume), Duration::from_secs(8 * 3600));
        assert!(before.elapsed_at(after_resume) >= Duration::from_secs(1800), "an 8h suspend must exceed a 30min idle timeout");
        assert_eq!(after_resume.elapsed_at(before), Duration::ZERO, "never negative");
    }

    #[test]
    fn real_clock_advances_and_is_not_behind_monotonic() {
        let a = Stamp::now();
        std::thread::sleep(Duration::from_millis(30));
        assert!(a.elapsed() >= Duration::from_millis(30));
        // BOOTTIME 只會比 MONOTONIC 多（多出休眠的時間），所以兩者之差不會是負的
        let mut m = libc::timespec { tv_sec: 0, tv_nsec: 0 };
        unsafe { libc::clock_gettime(libc::CLOCK_MONOTONIC, &mut m) };
        let mono = Duration::new(m.tv_sec as u64, m.tv_nsec as u32);
        assert!(Stamp::now().0 >= mono);
    }
}
