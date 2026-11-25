//! How fast the peer receives what a connection sends (draft-cheng-iccrg-delivery-rate-
//! estimation), and how much a round trip acknowledges (RFC 7661).

use std::collections::VecDeque;
use std::time::Duration;

use super::congestion::RateSample;
use super::send::{Stamp, Tally};
use crate::time::Instant;

/// What a connection counts to measure the rate of delivery.
#[derive(Clone, Debug)]
pub(crate) struct Rate {
    /// How many bytes the peer has acknowledged or reported as received in all.
    pub delivered: u64,
    /// When the latest of them were reported.
    pub delivered_at: Instant,
    /// When the first stretch of the flight that is on its way was sent.
    pub first_sent: Instant,
    /// The count of delivered bytes up to which samples are of a time when the application
    /// had nothing to send; zero when it has had something to send throughout.
    pub app_limited: u64,
    /// How many bytes were counted as lost in all.
    pub lost: u64,
    /// The latest rate that was measured, in bytes a second.
    pub latest: Option<u64>,
}

impl Rate {
    pub fn new(now: Instant) -> Rate {
        Rate { delivered: 0, delivered_at: now, first_sent: now, app_limited: 0, lost: 0, latest: None }
    }

    /// What a stretch that is sent at `now` is measured against. `before` bytes were in
    /// flight before it, `after` are with it.
    pub fn stamp(&mut self, now: Instant, before: u64, after: u64) -> Stamp {
        if before == 0 {
            // A flight starts: what was delivered before says nothing about it.
            self.first_sent = now;
            self.delivered_at = now;
        }
        Stamp {
            delivered: self.delivered,
            delivered_at: self.delivered_at,
            first_sent: self.first_sent,
            lost: self.lost,
            in_flight: after.min(u64::from(u32::MAX)) as u32,
            app_limited: self.app_limited != 0,
        }
    }

    /// Notes that the application has nothing more to send while `in_flight` bytes are on
    /// their way: the samples of everything up to those bytes tell what the application
    /// offered, which may be less than the path carries.
    pub fn limited_by_application(&mut self, in_flight: u64) {
        self.app_limited = (self.delivered + in_flight).max(1);
    }

    /// Counts what an acknowledgment that arrived at `now` reported as delivered.
    pub fn count(&mut self, now: Instant, delivered: u64) {
        if delivered > 0 {
            self.delivered += delivered;
            self.delivered_at = now;
        }
        if self.app_limited != 0 && self.delivered > self.app_limited {
            self.app_limited = 0;
        }
    }

    /// Fills in what an acknowledgment says about the rate, once what it reported is counted
    /// and what it made count as lost is too. Samples that span less than `min_rtt` tell of
    /// a burst of acknowledgments and give no rate.
    pub fn sample(&mut self, tally: &Tally, min_rtt: Option<Duration>, sample: &mut RateSample) {
        let Some(((sent, ..), stamp, _)) = tally.newest else { return };
        // The next sample is measured from the sending of this stretch on.
        self.first_sent = sent;
        let interval = sent.since(stamp.first_sent).max(self.delivered_at.since(stamp.delivered_at));
        let clamp = |value: u64| value.min(u64::from(u32::MAX)) as u32;
        sample.interval = interval;
        sample.span_delivered = self.delivered - stamp.delivered;
        sample.prior_delivered = stamp.delivered;
        sample.tx_in_flight = stamp.in_flight;
        sample.span_lost = clamp(self.lost - stamp.lost);
        sample.app_limited = stamp.app_limited;
        if interval.is_zero() || min_rtt.is_some_and(|min| interval < min) {
            return;
        }
        let rate = (u128::from(sample.span_delivered) * 1_000_000_000 / interval.as_nanos()).min(u128::from(u64::MAX)) as u64;
        sample.rate = Some(rate);
        self.latest = Some(rate);
    }
}

/// How long the acknowledgments of a round trip count at least (RFC 7661, section 4.5.1).
const SAMPLING_PERIOD: Duration = Duration::from_secs(1);

/// How much a round trip has acknowledged of late: the most that any round trip of the
/// last three, or of the last second if that is longer, has (RFC 7661, pipeACK).
#[derive(Clone, Debug, Default)]
pub(crate) struct PipeAck {
    /// The offset at which the round trip that is being counted ends.
    round_end: u64,
    /// How many bytes it has acknowledged so far.
    acked: u64,
    /// The counts of earlier round trips that no later one has exceeded, with when they
    /// ended, oldest first.
    samples: VecDeque<(Instant, u64)>,
}

impl PipeAck {
    /// Notes that `acked` bytes were acknowledged at `now`, moving the first outstanding
    /// offset to `una` while `nxt` is the next one to send.
    pub fn on_ack(&mut self, now: Instant, acked: u64, una: u64, nxt: u64, smoothed_rtt: Option<Duration>) {
        self.acked += acked;
        if una < self.round_end {
            return;
        }
        let sample = std::mem::take(&mut self.acked);
        self.round_end = nxt.max(una + 1);
        while self.samples.back().is_some_and(|(_, other)| *other <= sample) {
            self.samples.pop_back();
        }
        self.samples.push_back((now, sample));
        let period = smoothed_rtt.map_or(SAMPLING_PERIOD, |rtt| (rtt * 3).max(SAMPLING_PERIOD));
        while self.samples.front().is_some_and(|(at, _)| now.since(*at) > period) {
            self.samples.pop_front();
        }
    }

    /// The most a round trip has acknowledged of late.
    pub fn get(&self) -> u64 {
        self.samples.front().map_or(0, |(_, sample)| *sample)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::tcp::send::Records;

    fn ms(millis: u64) -> Instant {
        Instant::from_millis(millis)
    }

    #[test]
    fn the_rate_is_what_was_delivered_over_the_time_it_took() {
        let mut rate = Rate::new(ms(0));
        let mut records = Records::default();
        // Ten packets of 1000 bytes, one every millisecond, acknowledged 50 ms after each
        // was sent.
        for index in 0..10u64 {
            let stamp = rate.stamp(ms(index), index * 1000, (index + 1) * 1000);
            records.sent(1 + index * 1000, 1001 + index * 1000, ms(index), stamp);
        }
        let mut latest = RateSample::default();
        for index in 0..10u64 {
            let now = ms(50 + index);
            let mut tally = Tally::new(now, None, None, 0);
            records.acknowledge(1001 + index * 1000, &mut tally);
            latest = RateSample::default();
            rate.count(now, tally.delivered);
            rate.sample(&tally, Some(Duration::from_millis(50)), &mut latest);
            if index == 0 {
                // The first one spans the time from the start of the flight.
                assert_eq!((latest.interval, latest.span_delivered, latest.rate), (Duration::from_millis(50), 1000, Some(20_000)));
            }
        }
        // The last packet was sent when nothing had been delivered, 59 ms before the tenth
        // packet was: ten packets in 59 ms.
        assert_eq!((latest.interval, latest.span_delivered, latest.prior_delivered), (Duration::from_millis(59), 10_000, 0));
        assert_eq!(latest.rate, Some(10_000 * 1000 / 59));
        assert_eq!((latest.tx_in_flight, latest.app_limited, rate.delivered, rate.latest), (10_000, false, 10_000, latest.rate));
        // A packet sent in steady state: a round trip after the tenth, measured against what
        // had been delivered then.
        let stamp = rate.stamp(ms(60), 0, 1000);
        records.sent(10_001, 11_001, ms(60), stamp);
        let mut tally = Tally::new(ms(110), None, None, 0);
        records.acknowledge(11_001, &mut tally);
        let mut sample = RateSample::default();
        rate.count(ms(110), tally.delivered);
        rate.sample(&tally, Some(Duration::from_millis(50)), &mut sample);
        assert_eq!((sample.interval, sample.span_delivered, sample.prior_delivered, sample.rate), (Duration::from_millis(50), 1000, 10_000, Some(20_000)));
    }

    #[test]
    fn samples_of_an_application_that_had_nothing_to_send_say_so() {
        let mut rate = Rate::new(ms(0));
        let mut records = Records::default();
        let stamp = rate.stamp(ms(0), 0, 1000);
        records.sent(1, 1001, ms(0), stamp);
        rate.limited_by_application(1000);
        let stamp = rate.stamp(ms(5), 1000, 2000);
        assert!(stamp.app_limited);
        records.sent(1001, 2001, ms(5), stamp);
        let stamp = rate.stamp(ms(6), 2000, 3000);
        records.sent(2001, 3001, ms(6), stamp);
        let mut sample = RateSample::default();
        let mut tally = Tally::new(ms(20), None, None, 0);
        records.acknowledge(2001, &mut tally);
        rate.count(ms(20), tally.delivered);
        rate.sample(&tally, None, &mut sample);
        assert!(sample.app_limited);
        // Everything that was in flight when the application ran dry is delivered and more:
        // from here on the samples are of the path.
        assert_eq!(rate.app_limited, 0);
        let stamp = rate.stamp(ms(21), 1000, 2000);
        assert!(!stamp.app_limited);
        // A sample that spans less than the smallest round-trip time gives no rate.
        let mut tally = Tally::new(ms(22), None, None, 0);
        records.acknowledge(3001, &mut tally);
        let mut sample = RateSample::default();
        rate.count(ms(22), tally.delivered);
        rate.sample(&tally, Some(Duration::from_millis(30)), &mut sample);
        assert_eq!((sample.rate, sample.span_delivered), (None, 3000));
        rate.lost += 500;
        assert_eq!(rate.stamp(ms(30), 0, 100).lost, 500);
    }

    #[test]
    fn the_most_a_round_trip_acknowledged_is_remembered_for_a_while() {
        let mut pipe = PipeAck::default();
        let rtt = Some(Duration::from_millis(100));
        pipe.on_ack(ms(0), 0, 1, 10_001, rtt);
        assert_eq!(pipe.get(), 0);
        pipe.on_ack(ms(50), 4000, 4001, 12_001, rtt);
        pipe.on_ack(ms(100), 6000, 10_001, 14_001, rtt);
        assert_eq!(pipe.get(), 10_000, "a round trip ends when what was sent at its start is acknowledged");
        pipe.on_ack(ms(200), 4000, 14_001, 15_001, rtt);
        assert_eq!(pipe.get(), 10_000);
        pipe.on_ack(ms(1150), 1000, 15_001, 15_001, rtt);
        assert_eq!(pipe.get(), 4000, "after a second the largest count is forgotten");
        pipe.on_ack(ms(2300), 500, 15_501, 15_501, rtt);
        assert_eq!(pipe.get(), 500);
    }
}
