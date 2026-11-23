//! A coalesced monitor: the UI never owns scan results or a probe queue.

use crate::model::{PortResult, PortState, Transport};
use std::{collections::VecDeque, net::IpAddr, sync::Mutex};

#[derive(Debug, Clone)]
pub(crate) struct Snapshot {
    pub phase: &'static str,
    pub total: u64,
    pub done: u64,
    pub discovered: usize,
    pub open: usize,
    pub recent_hosts: Vec<IpAddr>,
    pub recent_ports: VecDeque<(IpAddr, u16, Transport)>,
}
#[derive(Debug)]
pub(crate) struct Monitor(Mutex<Snapshot>);
impl Monitor {
    pub fn new() -> Self {
        Self(Mutex::new(Snapshot {
            phase: "Preparing",
            total: 0,
            done: 0,
            discovered: 0,
            open: 0,
            recent_hosts: vec![],
            recent_ports: VecDeque::with_capacity(96),
        }))
    }
    fn update(&self, f: impl FnOnce(&mut Snapshot)) {
        f(&mut self.0.lock().unwrap_or_else(|p| p.into_inner()));
    }
    pub fn phase(&self, phase: &'static str, total: u64) {
        self.update(|s| {
            s.phase = phase;
            s.total = total;
            s.done = 0;
        });
    }
    pub fn discovered(&self, n: usize, targets: &[IpAddr]) {
        self.update(|s| {
            s.discovered = n;
            s.recent_hosts = targets.iter().copied().take(96).collect();
        });
    }
    pub fn probe(&self, ip: IpAddr, p: &PortResult) {
        self.update(|s| {
            s.done += 1;
            if p.state == PortState::Open {
                s.open += 1;
                if s.recent_ports.len() == 96 {
                    s.recent_ports.pop_front();
                }
                s.recent_ports.push_back((ip, p.port, p.transport));
            }
        });
    }
    pub fn snapshot(&self) -> Snapshot {
        self.0.lock().unwrap_or_else(|p| p.into_inner()).clone()
    }
}
