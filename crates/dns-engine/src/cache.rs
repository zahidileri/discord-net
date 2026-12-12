use std::collections::HashMap;
use std::time::{Duration, Instant};

use hickory_proto::op::{Message, Query, ResponseCode};
use hickory_proto::rr::RData;

const MAX_ENTRIES: usize = 256;
pub(crate) const MAX_ENTRY_WIRE_BYTES: usize = 4096;

#[derive(Debug, Clone, PartialEq, Eq, Hash)]
pub(crate) struct Key {
    pub query: Query,
    pub recursion_desired: bool,
    pub checking_disabled: bool,
    pub dnssec_ok: bool,
}

#[derive(Default)]
pub(crate) struct Cache {
    entries: HashMap<Key, Entry>,
}

struct Entry {
    response: Message,
    stored_at: Instant,
    ttl: Duration,
}

impl Cache {
    pub fn get(&mut self, key: &Key, now: Instant) -> Option<Message> {
        let entry = self.entries.get(key)?;
        let elapsed = now.saturating_duration_since(entry.stored_at);
        if elapsed >= entry.ttl {
            self.entries.remove(key);
            return None;
        }
        let mut response = entry.response.clone();
        age_records(&mut response, elapsed.as_secs() as u32);
        Some(response)
    }

    pub fn insert(&mut self, key: Key, response: &Message, cache_limit: u32, now: Instant) {
        let Some(ttl) = response_ttl(response, &key.query).map(|ttl| ttl.min(cache_limit)) else {
            return;
        };
        if ttl == 0 {
            return;
        }
        if self.entries.len() >= MAX_ENTRIES && !self.entries.contains_key(&key) {
            self.entries
                .retain(|_, entry| now.saturating_duration_since(entry.stored_at) < entry.ttl);
            if self.entries.len() >= MAX_ENTRIES
                && let Some(oldest) = self
                    .entries
                    .iter()
                    .min_by_key(|(_, entry)| entry.stored_at)
                    .map(|(key, _)| key.clone())
            {
                self.entries.remove(&oldest);
            }
        }
        self.entries.insert(
            key,
            Entry {
                response: response.clone(),
                stored_at: now,
                ttl: Duration::from_secs(u64::from(ttl)),
            },
        );
    }
}

pub(crate) fn age_records(message: &mut Message, elapsed: u32) {
    for record in message
        .answers
        .iter_mut()
        .chain(&mut message.authorities)
        .chain(&mut message.additionals)
    {
        record.ttl = record.ttl.saturating_sub(elapsed);
    }
}

pub(crate) fn clamp_negative_soa(message: &mut Message, query: &Query) {
    let status = message.metadata.response_code;
    if status == ResponseCode::NXDomain
        || status == ResponseCode::NoError && !has_answer(message, query)
    {
        for record in &mut message.authorities {
            if let RData::SOA(soa) = &record.data {
                record.ttl = record.ttl.min(soa.minimum);
            }
        }
    }
}

fn response_ttl(message: &Message, query: &Query) -> Option<u32> {
    if !matches!(
        message.metadata.response_code,
        ResponseCode::NoError | ResponseCode::NXDomain
    ) {
        return None;
    }
    let record_ttl = message
        .answers
        .iter()
        .chain(&message.authorities)
        .chain(&message.additionals)
        .map(|record| record.ttl)
        .min()?;
    if message.metadata.response_code == ResponseCode::NoError && has_answer(message, query) {
        return Some(record_ttl);
    }
    // RFC 2308 negative caching requires an authority SOA and its minimum field.
    let soa_minimum = message
        .authorities
        .iter()
        .filter_map(|record| match &record.data {
            RData::SOA(_) => Some(record.ttl),
            _ => None,
        })
        .min()?;
    Some(record_ttl.min(soa_minimum))
}

fn has_answer(message: &Message, query: &Query) -> bool {
    message
        .answers
        .iter()
        .any(|record| record.record_type() == query.query_type)
}

#[cfg(test)]
mod tests {
    use std::net::Ipv4Addr;

    use hickory_proto::op::OpCode;
    use hickory_proto::rr::rdata::A;
    use hickory_proto::rr::{Name, Record, RecordType};

    use super::*;

    fn cache_key(index: usize) -> Key {
        Key {
            query: Query::query(
                Name::from_ascii(format!("cdn{index}.discord.com.")).unwrap(),
                RecordType::A,
            ),
            recursion_desired: true,
            checking_disabled: false,
            dnssec_ok: false,
        }
    }

    fn positive(key: &Key, ttl: u32) -> Message {
        let mut message = Message::response(0, OpCode::Query);
        message.add_query(key.query.clone());
        message.answers.push(Record::from_rdata(
            key.query.name.clone(),
            ttl,
            RData::A(A(Ipv4Addr::new(192, 0, 2, 1))),
        ));
        message
    }

    #[test]
    fn ages_records_honors_http_freshness_and_does_not_store_zero_ttl() {
        let mut cache = Cache::default();
        let now = Instant::now();
        let key = cache_key(0);
        cache.insert(key.clone(), &positive(&key, 0), 10, now);
        assert!(cache.get(&key, now).is_none());
        cache.insert(key.clone(), &positive(&key, 30), 10, now);
        assert_eq!(
            cache
                .get(&key, now + Duration::from_secs(3))
                .unwrap()
                .answers[0]
                .ttl,
            27
        );
        assert!(cache.get(&key, now + Duration::from_secs(10)).is_none());
    }

    #[test]
    fn evicts_oldest_live_entry_when_capacity_is_reached() {
        let mut cache = Cache::default();
        let now = Instant::now();
        for index in 0..=MAX_ENTRIES {
            let key = cache_key(index);
            let response = positive(&key, 60);
            cache.insert(
                key,
                &response,
                u32::MAX,
                now + Duration::from_millis(index as u64),
            );
        }
        assert_eq!(cache.entries.len(), MAX_ENTRIES);
        let later = now + Duration::from_secs(1);
        assert!(cache.get(&cache_key(0), later).is_none());
        assert!(cache.get(&cache_key(MAX_ENTRIES), later).is_some());
    }
}
