//! Bound retained capacity per channel independently of send queue depth.
use super::MAX_MESSAGE;

const MAX_SPARES: usize = 8;

#[derive(Default)]
pub(super) struct PayloadPool {
    buffers: Vec<Vec<u8>>,
    used: bool,
}

impl PayloadPool {
    pub(super) fn take(&mut self, len: usize) -> Option<Vec<u8>> {
        self.used = true;
        let index = self
            .buffers
            .iter()
            .enumerate()
            .filter(|(_, v)| v.capacity() >= len)
            .min_by_key(|(_, v)| v.capacity())?
            .0;
        Some(self.buffers.swap_remove(index))
    }

    pub(super) fn recycle(&mut self, mut payload: Vec<u8>) {
        if !(1..=MAX_MESSAGE).contains(&payload.capacity()) {
            return;
        }
        self.used = true;
        if self.buffers.len() == MAX_SPARES {
            // After a shift to larger messages, displace a buffer that
            // would otherwise miss every request and prevent reuse.
            let Some(index) = self
                .buffers
                .iter()
                .position(|v| v.capacity() < payload.capacity())
            else {
                return;
            };
            self.buffers.swap_remove(index);
        }
        payload.clear();
        self.buffers.push(payload);
    }

    // A gap between ACKs can briefly empty the queue during a burst. Keep
    // the buffers until a full maintenance interval has passed without use.
    pub(super) fn idle_tick(&mut self) {
        if !std::mem::take(&mut self.used) {
            self.buffers = Vec::new();
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn mixed_sizes_reuse_the_smallest_fit_and_bound_capacity() {
        let mut pool = PayloadPool::default();
        for len in [32, 256, MAX_MESSAGE] {
            pool.recycle(vec![1; len]);
        }
        let small = pool.take(33).unwrap();
        assert_eq!(small.capacity(), 256);
        assert!(small.is_empty());
        assert!(pool.take(MAX_MESSAGE + 1).is_none());
        pool.recycle(vec![1; MAX_MESSAGE + 1]);
        assert_eq!(pool.buffers.len(), 2);
        for _ in 0..20 {
            pool.recycle(vec![1; 64]);
        }
        assert_eq!(pool.buffers.len(), MAX_SPARES);
        for _ in 0..20 {
            pool.recycle(vec![1; MAX_MESSAGE]);
        }
        assert_eq!(
            pool.buffers.iter().map(Vec::capacity).sum::<usize>(),
            MAX_SPARES * MAX_MESSAGE
        );
    }

    #[test]
    fn a_busy_burst_survives_a_tick_but_idle_storage_is_released() {
        let mut pool = PayloadPool::default();
        for _ in 0..MAX_SPARES {
            pool.recycle(vec![1; MAX_MESSAGE]);
        }
        for _ in 0..4 {
            pool.idle_tick();
            let burst: Vec<_> = (0..MAX_SPARES)
                .map(|_| pool.take(MAX_MESSAGE).unwrap())
                .collect();
            assert!(pool.take(MAX_MESSAGE).is_none());
            for payload in burst {
                pool.recycle(payload);
            }
        }
        pool.idle_tick();
        pool.idle_tick();
        assert_eq!(pool.buffers.capacity(), 0);
    }
}
