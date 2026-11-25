//! Counters: what the stack received, sent and dropped, and why.

use crate::sync::atomic::{AtomicU64, Ordering};

macro_rules! reasons {
    ($($(#[$doc:meta])* $name:ident,)*) => {
        /// Why a packet was dropped. Every place that drops a packet names one of these, and
        /// each has a counter in [`Stats`].
        #[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
        #[non_exhaustive]
        pub enum DropReason {
            $($(#[$doc])* $name,)*
        }

        impl DropReason {
            /// Every reason there is.
            pub const ALL: &'static [DropReason] = &[$(DropReason::$name,)*];
        }
    };
}

reasons! {
    /// The IP header is cut short or has a field that cannot be.
    IpHeader,
    /// The checksum of the IPv4 header is wrong.
    IpChecksum,
    /// The source address is one that packets cannot come from.
    IpSource,
    /// The packet carries a source route.
    SourceRoute,
    /// The extension headers of an IPv6 packet are wrong or ask for something the stack does
    /// not do.
    ExtensionHeader,
    /// The packet is for another host.
    NotLocal,
    /// Nothing takes the protocol of the packet.
    Protocol,
    /// The transport header is cut short or has a field that cannot be.
    TransportHeader,
    /// The checksum of the transport header is wrong.
    TransportChecksum,
    /// No socket takes the packet.
    NoSocket,
    /// No route leads to the destination.
    NoRoute,
    /// The packet is larger than the link takes.
    TooBig,
    /// The output queue of the port is full.
    QueueFull,
    /// The ICMP message is one the stack does not act on.
    IcmpIgnored,
    /// The packet is a fragment, which the stack does not put together.
    Reassembly,
}

/// The counters of the traffic of an interface or of the whole stack.
#[derive(Debug, Default)]
pub(crate) struct Counters {
    rx_packets: AtomicU64,
    rx_bytes: AtomicU64,
    tx_packets: AtomicU64,
    tx_bytes: AtomicU64,
}

/// What an interface or the whole stack has received and sent.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct Traffic {
    /// Packets received.
    pub rx_packets: u64,
    /// Bytes received.
    pub rx_bytes: u64,
    /// Packets handed to devices.
    pub tx_packets: u64,
    /// Bytes handed to devices.
    pub tx_bytes: u64,
}

/// What the IP layer has counted.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct IpCounts {
    /// Packets that arrived with an IP header that is right.
    pub received: u64,
    /// Of those, the ones that were for the stack and went to what takes their protocol.
    pub delivered: u64,
    /// Packets the stack itself sent.
    pub sent: u64,
}

/// The counters of the IP layer.
#[derive(Debug, Default)]
pub(crate) struct IpCounters {
    pub received: AtomicU64,
    pub delivered: AtomicU64,
    pub sent: AtomicU64,
}

/// What ICMP has counted, over IPv4 and IPv6 together.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct IcmpCounts {
    /// Messages that arrived for the stack with a checksum that is right.
    pub received: u64,
    /// Echo requests the stack answered itself.
    pub echoes_answered: u64,
}

/// The counters of ICMP.
#[derive(Debug, Default)]
pub(crate) struct IcmpCounters {
    pub received: AtomicU64,
    pub echoes_answered: AtomicU64,
}

/// The counters of a stack.
#[derive(Debug)]
pub struct Stats {
    drops: Vec<AtomicU64>,
    pub(crate) total: Counters,
    pub(crate) ip: IpCounters,
    pub(crate) icmp: IcmpCounters,
}

impl Default for Stats {
    fn default() -> Stats {
        Stats {
            drops: DropReason::ALL.iter().map(|_| AtomicU64::new(0)).collect(),
            total: Counters::default(),
            ip: IpCounters::default(),
            icmp: IcmpCounters::default(),
        }
    }
}

impl Stats {
    /// Counts a packet dropped for `reason`.
    pub(crate) fn drop(&self, reason: DropReason) {
        self.drops[reason as usize].fetch_add(1, Ordering::Relaxed);
    }

    /// How many packets were dropped for `reason`.
    pub fn dropped(&self, reason: DropReason) -> u64 {
        self.drops[reason as usize].load(Ordering::Relaxed)
    }

    /// How many packets were dropped for any reason.
    pub fn dropped_total(&self) -> u64 {
        self.drops.iter().map(|count| count.load(Ordering::Relaxed)).sum()
    }

    /// The reasons packets were dropped for, each with its count.
    pub fn drops(&self) -> impl Iterator<Item = (DropReason, u64)> + '_ {
        DropReason::ALL.iter().map(|reason| (*reason, self.dropped(*reason))).filter(|(_, count)| *count > 0)
    }

    /// What all interfaces together have received and sent.
    pub fn traffic(&self) -> Traffic {
        self.total.get()
    }

    /// What the IP layer has counted.
    pub fn ip(&self) -> IpCounts {
        let read = |counter: &AtomicU64| counter.load(Ordering::Relaxed);
        IpCounts {
            received: read(&self.ip.received),
            delivered: read(&self.ip.delivered),
            sent: read(&self.ip.sent),
        }
    }

    /// What ICMP has counted.
    pub fn icmp(&self) -> IcmpCounts {
        let read = |counter: &AtomicU64| counter.load(Ordering::Relaxed);
        IcmpCounts {
            received: read(&self.icmp.received),
            echoes_answered: read(&self.icmp.echoes_answered),
        }
    }
}

impl Counters {
    pub(crate) fn get(&self) -> Traffic {
        Traffic {
            rx_packets: self.rx_packets.load(Ordering::Relaxed),
            rx_bytes: self.rx_bytes.load(Ordering::Relaxed),
            tx_packets: self.tx_packets.load(Ordering::Relaxed),
            tx_bytes: self.tx_bytes.load(Ordering::Relaxed),
        }
    }

    pub(crate) fn received(&self, bytes: usize) {
        self.rx_packets.fetch_add(1, Ordering::Relaxed);
        self.rx_bytes.fetch_add(bytes as u64, Ordering::Relaxed);
    }

    pub(crate) fn sent(&self, bytes: usize) {
        self.tx_packets.fetch_add(1, Ordering::Relaxed);
        self.tx_bytes.fetch_add(bytes as u64, Ordering::Relaxed);
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn every_reason_has_a_counter_of_its_own() {
        let stats = Stats::default();
        for (index, reason) in DropReason::ALL.iter().enumerate() {
            assert_eq!(*reason as usize, index);
            for _ in 0..=index {
                stats.drop(*reason);
            }
        }
        for (index, reason) in DropReason::ALL.iter().enumerate() {
            assert_eq!(stats.dropped(*reason), index as u64 + 1);
        }
        let all = DropReason::ALL.len() as u64;
        assert_eq!(stats.dropped_total(), all * (all + 1) / 2);
        assert_eq!(stats.drops().count(), DropReason::ALL.len());
    }
}
