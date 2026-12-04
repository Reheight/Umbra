//! What things cost: disk use on this device, what a community takes on
//! every member's device, and what joining one would mean. Also the
//! warnings that follow from the numbers.

use std::time::Duration;

use umbra_proto::InviteHint;

use super::*;

/// What one device's leaf costs every member: the credential carries a
/// post-quantum identity key and its signature on the device key.
const LEAF_BYTES: u64 = 5_500;
const MB: u64 = 1024 * 1024;

fn mb(n: u64) -> String {
    if n >= 10 * MB { format!("{} MB", n / MB) } else { format!("{:.1} MB", n as f64 / MB as f64) }
}

fn tier(devices: u64) -> &'static str {
    match devices {
        0..50 => "small",
        50..300 => "medium",
        300..1000 => "large",
        _ => "very large",
    }
}

impl Core {
    /// What each of `relays` says about itself. Unreachable ones are listed
    /// as such; with the network cut, nothing is asked.
    async fn probe_relays(&self, relays: &[String]) -> Vec<RelayCapsDto> {
        let net = self.net();
        let relays: Vec<String> = relays.iter().take(6).cloned().collect();
        // Through hops, there is no path to a relay before its list of
        // relaying members is known; and building one takes a moment.
        self.learn_hop_relays(&relays).await;
        let infos = futures_util::future::join_all(relays.iter().map(|url| {
            let net = net.clone();
            async move {
                match net {
                    Some(n) => umbra_net::rt::timeout(Duration::from_secs(20), n.info(url)).await.ok().and_then(|r| r.ok()),
                    None => None,
                }
            }
        }))
        .await;
        let mut out = Vec::new();
        for (url, info) in relays.iter().zip(infos) {
            out.push(match info {
                Some(i) => RelayCapsDto {
                    url: url.clone(),
                    reachable: true,
                    files: i.files,
                    sfu: i.sfu,
                    turn: i.turn,
                    ttl_days: (i.ttl_secs / 86_400) as u32,
                    max_blob_kb: (i.max_blob / 1024) as u32,
                },
                None => RelayCapsDto { url: url.clone(), reachable: false, files: false, sfu: false, turn: false, ttl_days: 0, max_blob_kb: 0 },
            });
        }
        out
    }

    /// Disk use of this profile, by community.
    pub async fn storage(&self) -> Result<StorageDto> {
        let usage = self.inner.store.usage()?;
        let st = self.inner.st.lock().await;
        let mut convs: Vec<ConvStorageDto> = usage
            .convs
            .iter()
            .map(|u| {
                let h = hx(&u.conv);
                let other: u64 = usage.kv.iter().filter(|(k, _)| k.split('/').nth(1) == Some(h.as_str())).map(|(_, n)| *n).sum();
                let conv = st.convs.get(&u.conv);
                ConvStorageDto {
                    name: conv.and_then(|c| c.ledger.state()).map(|s| s.name.clone()).unwrap_or_default(),
                    is_dm: conv.and_then(|c| c.ledger.state()).is_some_and(|s| s.is_dm),
                    gone: conv.is_none(),
                    conv: h,
                    messages: u.messages,
                    message_bytes: u.message_bytes,
                    ledger_ops: u.ops,
                    ledger_bytes: u.op_bytes,
                    file_bytes: u.file_bytes,
                    other_bytes: other,
                    total_bytes: u.message_bytes + u.op_bytes + u.file_bytes + other,
                }
            })
            .collect();
        convs.sort_by_key(|c| std::cmp::Reverse(c.total_bytes));
        Ok(StorageDto {
            total_bytes: usage.total_bytes,
            free_bytes: usage.free_bytes,
            mls_bytes: usage.mls_bytes,
            file_bytes: usage.file_bytes,
            file_cache_mb: self.prefs().file_cache_mb,
            convs,
        })
    }

    /// Drop every cached attachment on this device. They download again
    /// when opened, as long as a relay still has them.
    pub async fn clear_file_cache(&self) -> Result<u64> {
        let n = self.inner.store.file_evict(0)?;
        self.inner.store.reclaim(u32::MAX)?;
        Ok(n)
    }

    /// What a community costs, here and for every member, with warnings.
    pub async fn footprint(&self, conv: &str) -> Result<FootprintDto> {
        let id: ConvId = unhex(conv)?;
        let usage = self.inner.store.usage()?;
        let now = now_ms();
        let (month_count, month_bytes) = self.inner.store.bytes_since(&id, now.saturating_sub(30 * 86_400_000))?;
        let (mut dto, relays, attachments) = {
            let st = self.inner.st.lock().await;
            let c = st.convs.get(&id).ok_or(CoreError::NotFound("conversation"))?;
            let s = c.ledger.state().ok_or(CoreError::NotFound("community"))?;
            let devices = c.group.as_ref().map(|g| st.mls.leaf_keys(g).len()).unwrap_or(0) as u64;
            let u = usage.convs.iter().find(|u| u.conv == id).cloned().unwrap_or_default();
            let h = hx(&id);
            let snapshot: u64 = usage.kv.iter().filter(|(k, _)| *k == format!("snap/{h}")).map(|(_, n)| *n).sum();
            let ledger_bytes = u.op_bytes + snapshot;
            let tree_bytes = devices * LEAF_BYTES;
            let keep = s.policy.retention_days as u64;
            // With retention, messages level off; without, they add up.
            let year_bytes = if keep > 0 { month_bytes * keep.min(365) / 30 } else { month_bytes * 12 };
            let dto = FootprintDto {
                members: s.members.len() as u32,
                devices: devices as u32,
                tier: tier(devices).into(),
                upgraded: s.proto >= PROTO_V4,
                tree_bytes,
                ledger_ops: u.ops,
                ledger_bytes,
                join_bytes: tree_bytes + ledger_bytes,
                messages: u.messages,
                message_bytes: u.message_bytes,
                file_bytes: u.file_bytes,
                month_messages: month_count,
                month_bytes,
                year_bytes,
                retention_days: s.policy.retention_days,
                relays: Vec::new(),
                warnings: Vec::new(),
            };
            (dto, c.relays(), s.policy.attachments)
        };
        dto.relays = self.probe_relays(&relays).await;
        let mut warn = |level: &'static str, text: String| dto.warnings.push(WarningDto { level, text });
        let devices = dto.devices as u64;
        if !dto.upgraded {
            if devices > 250 || dto.ledger_ops > 250 {
                warn(
                    "danger",
                    "This community is close to the size at which new members can no longer join in the older format. The owner can upgrade it under Storage."
                        .into(),
                );
            } else if dto.ledger_ops > 100 {
                warn("warn", "In the older format the record of changes only grows, on every member's device. Upgrading lets devices drop the old part.".into());
            }
        }
        if devices >= 300 {
            warn(
                if devices >= 1000 { "danger" } else { "warn" },
                format!(
                    "With {devices} devices, every member stores about {} for the encrypted group alone, and someone joining downloads as much before they can read anything. That grows with every device.",
                    mb(dto.tree_bytes)
                ),
            );
        }
        if dto.retention_days == 0 && dto.message_bytes > 50 * MB {
            warn(
                "warn",
                format!(
                    "Messages are kept for good and take {} on this device, growing by about {} a year at the current pace. A retention time under Storage puts a ceiling on that for everyone.",
                    mb(dto.message_bytes),
                    mb(dto.year_bytes)
                ),
            );
        }
        let reachable: Vec<&RelayCapsDto> = dto.relays.iter().filter(|r| r.reachable).collect();
        if !dto.relays.is_empty() && !reachable.is_empty() {
            if attachments && reachable.iter().all(|r| !r.files) {
                warn("danger", "Attachments are switched on, but none of this community's relays carries them. Sending files will fail until a relay that does is added, or attachments are switched off.".into());
            } else if attachments && reachable.iter().any(|r| !r.files) {
                warn("warn", "Some of this community's relays do not carry attachments. Files only travel through the others.".into());
            }
            if devices > 25 && reachable.iter().all(|r| !r.sfu) {
                warn("warn", "None of this community's relays forwards call media. Calls with many people connect everyone to everyone, which stops working well beyond a handful.".into());
            }
            if let Some(shortest) = reachable.iter().map(|r| r.ttl_days).filter(|d| *d > 0).min()
                && shortest < 7
            {
                warn("info", format!("A relay keeps messages for {shortest} days. Members away longer depend on other members to fill them in."));
            }
        }
        Ok(dto)
    }

    /// What an invite link leads to, before asking to join: the name, what
    /// the inviter said about the size, and whether the relays answer.
    pub async fn preview_invite(&self, link: &str) -> Result<InvitePreviewDto> {
        let (mut invite, hint) = Invite::decode_with_hint(link)?;
        invite.relays = clean_relays(&invite.relays);
        let already_member = self.inner.st.lock().await.convs.get(&invite.community).is_some_and(|c| c.rec.status == ConvStatus::Active);
        let relays = self.probe_relays(&invite.relays).await;
        let mut warnings = Vec::new();
        let asked = self.net().is_some();
        if invite.relays.is_empty() {
            warnings.push(WarningDto { level: "danger", text: "This invite names no relay, so there is no way to reach the community.".into() });
        } else if asked && relays.iter().all(|r| !r.reachable) {
            warnings.push(WarningDto { level: "danger", text: "None of the community's relays answered. Joining will not complete until one does.".into() });
        } else if !asked {
            warnings.push(WarningDto { level: "info", text: "The network is off, so the relays were not checked.".into() });
        }
        let sync_bytes = hint.as_ref().map(|h| h.members as u64 * LEAF_BYTES + 200_000).unwrap_or(0);
        if let Some(h) = &hint {
            if h.members >= 300 {
                warnings.push(WarningDto {
                    level: "warn",
                    text: format!(
                        "A {} community: joining downloads at least {} and this device keeps that much for the encrypted group, before any messages.",
                        tier(h.members as u64),
                        mb(sync_bytes)
                    ),
                });
            }
            if !h.upgraded {
                warnings.push(WarningDto { level: "info", text: "This community uses the older format: nothing in it expires, and its record of changes only grows.".into() });
            }
            if h.attachments && relays.iter().any(|r| r.reachable) && relays.iter().filter(|r| r.reachable).all(|r| !r.files) {
                warnings.push(WarningDto { level: "info", text: "Its relays do not carry attachments.".into() });
            }
        }
        Ok(InvitePreviewDto {
            community: hx(&invite.community),
            name: invite.name_hint.chars().take(64).collect(),
            already_member,
            members: hint.as_ref().map(|h| h.members),
            retention_days: hint.as_ref().map(|h| h.retention_days),
            attachments: hint.as_ref().map(|h| h.attachments),
            upgraded: hint.as_ref().map(|h| h.upgraded),
            sync_bytes,
            relays,
            warnings,
        })
    }

    /// What an invite says about the community. The inviter writes it and
    /// nothing checks it: it is a hint for the person deciding to join.
    pub(super) fn invite_hint(c: &Conv) -> Option<InviteHint> {
        let s = c.ledger.state()?;
        (!s.is_dm).then_some(InviteHint {
            members: s.members.len() as u32,
            retention_days: s.policy.retention_days,
            attachments: s.policy.attachments,
            upgraded: s.proto >= PROTO_V4,
        })
    }
}
