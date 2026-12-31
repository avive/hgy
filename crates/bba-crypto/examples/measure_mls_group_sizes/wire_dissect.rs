//! Byte-exact RFC 9420 TLS wire dissection for `RatchetTree`, `GroupInfo`, `Welcome`, and
//! `PublicMessage(Commit)`. Every parser asserts that the sum of its buckets equals `raw.len()`.

use crate::err;
use bba_crypto::{
    GROUP_STATEMENTS_EXTENSION_TYPE, MlsDeviceBindingCredential, decode_group_statements,
};
use std::collections::HashSet;
use std::error::Error;

struct WireCursor<'a> {
    rest: &'a [u8],
}

impl<'a> WireCursor<'a> {
    fn new(raw: &'a [u8]) -> Self {
        Self { rest: raw }
    }

    fn is_empty(&self) -> bool {
        self.rest.is_empty()
    }

    fn read_exact(&mut self, n: usize) -> Result<&'a [u8], Box<dyn Error>> {
        if self.rest.len() < n {
            return Err(err("truncated TLS wire bytes"));
        }
        let (head, tail) = self.rest.split_at(n);
        self.rest = tail;
        Ok(head)
    }

    fn read_u8(&mut self) -> Result<u8, Box<dyn Error>> {
        Ok(self.read_exact(1)?[0])
    }

    fn read_u16(&mut self) -> Result<u16, Box<dyn Error>> {
        let b = self.read_exact(2)?;
        Ok(u16::from_be_bytes([b[0], b[1]]))
    }

    fn read_u32(&mut self) -> Result<u32, Box<dyn Error>> {
        let b = self.read_exact(4)?;
        Ok(u32::from_be_bytes([b[0], b[1], b[2], b[3]]))
    }

    fn read_u64(&mut self) -> Result<u64, Box<dyn Error>> {
        let b = self.read_exact(8)?;
        Ok(u64::from_be_bytes([
            b[0], b[1], b[2], b[3], b[4], b[5], b[6], b[7],
        ]))
    }

    fn read_varint_with_width(&mut self) -> Result<(usize, usize), Box<dyn Error>> {
        let b0 = self.read_u8()?;
        match b0 >> 6 {
            0 => Ok((usize::from(b0 & 0x3f), 1)),
            1 => {
                let b1 = self.read_u8()?;
                Ok((usize::from(u16::from_be_bytes([b0 & 0x3f, b1])), 2))
            }
            2 => {
                let t = self.read_exact(3)?;
                let v = u32::from_be_bytes([b0 & 0x3f, t[0], t[1], t[2]]);
                Ok((usize::try_from(v)?, 4))
            }
            _ => Err(err("unsupported 8-byte TLS varint")),
        }
    }

    fn read_vec_with_prefix(&mut self) -> Result<(&'a [u8], usize), Box<dyn Error>> {
        let (len, prefix) = self.read_varint_with_width()?;
        let data = self.read_exact(len)?;
        Ok((data, prefix))
    }
}

#[derive(Debug, Default, Clone)]
pub(crate) struct RatchetTreeBreakdown {
    pub(crate) total_bytes: usize,
    pub(crate) total_nodes: usize,
    pub(crate) active_leaves: usize,
    pub(crate) blank_leaves: usize,
    pub(crate) populated_parents: usize,
    pub(crate) blank_parents: usize,
    pub(crate) unmerged_leaf_refs: usize,
    pub(crate) keys: usize,
    pub(crate) leaf_enc_keys: usize,
    pub(crate) leaf_sig_keys: usize,
    pub(crate) parent_enc_keys: usize,
    pub(crate) credentials: usize,
    pub(crate) credential_binding_sigs: usize,
    pub(crate) credential_headers: usize,
    pub(crate) signatures: usize,
    pub(crate) rest_capabilities: usize,
    pub(crate) rest_lifetimes_and_hashes: usize,
    pub(crate) rest_extensions: usize,
    pub(crate) rest_unmerged_leaves: usize,
    pub(crate) rest_framing: usize,
}

impl RatchetTreeBreakdown {
    pub(crate) fn rest_total(&self) -> usize {
        self.rest_capabilities
            + self.rest_lifetimes_and_hashes
            + self.rest_extensions
            + self.rest_unmerged_leaves
            + self.rest_framing
    }
}

pub(crate) fn dissect_ratchet_tree(raw: &[u8]) -> Result<RatchetTreeBreakdown, Box<dyn Error>> {
    let mut b = RatchetTreeBreakdown {
        total_bytes: raw.len(),
        ..Default::default()
    };
    let mut outer = WireCursor::new(raw);
    let (tree_slice, outer_prefix) = outer.read_vec_with_prefix()?;
    if !outer.is_empty() {
        return Err(err("trailing bytes after RatchetTree"));
    }
    b.rest_framing += outer_prefix;

    let mut cur = WireCursor::new(tree_slice);
    while !cur.is_empty() {
        let idx = b.total_nodes;
        b.total_nodes += 1;
        let present = cur.read_u8()?;
        b.rest_framing += 1;
        if present == 0 {
            if idx.is_multiple_of(2) {
                b.blank_leaves += 1;
            } else {
                b.blank_parents += 1;
            }
            continue;
        }
        if present != 1 {
            return Err(err(format!("unexpected optional<Node> tag {present}")));
        }
        let node_type = cur.read_u8()?;
        b.rest_framing += 1;
        match node_type {
            1 => {
                b.active_leaves += 1;
                let (enc, p) = cur.read_vec_with_prefix()?;
                b.rest_framing += p;
                b.leaf_enc_keys += enc.len();
                b.keys += enc.len();

                let (sig_pk, p) = cur.read_vec_with_prefix()?;
                b.rest_framing += p;
                b.leaf_sig_keys += sig_pk.len();
                b.keys += sig_pk.len();

                let cred_type = cur.read_u16()?;
                if cred_type != 0x0001 {
                    return Err(err(format!("unexpected credential type 0x{cred_type:04x}")));
                }
                b.rest_framing += 2;
                let (cred_id, p) = cur.read_vec_with_prefix()?;
                b.rest_framing += p;
                b.credentials += cred_id.len();
                let parsed_cred = MlsDeviceBindingCredential::from_bytes(cred_id)?;
                b.credential_binding_sigs += parsed_cred.binding_signature.len();
                b.credential_headers += cred_id.len() - parsed_cred.binding_signature.len();

                for _ in 0..5 {
                    let (cap, p) = cur.read_vec_with_prefix()?;
                    b.rest_framing += p;
                    b.rest_capabilities += cap.len();
                }

                let src = cur.read_u8()?;
                b.rest_framing += 1;
                match src {
                    1 => {
                        let _ = cur.read_exact(16)?;
                        b.rest_lifetimes_and_hashes += 16;
                    }
                    2 => {}
                    3 => {
                        let (ph, p) = cur.read_vec_with_prefix()?;
                        b.rest_framing += p;
                        b.rest_lifetimes_and_hashes += ph.len();
                    }
                    other => return Err(err(format!("unexpected leaf_node_source {other}"))),
                }

                let (ext, p) = cur.read_vec_with_prefix()?;
                b.rest_framing += p;
                b.rest_extensions += ext.len();

                let (sig, p) = cur.read_vec_with_prefix()?;
                b.rest_framing += p;
                b.signatures += sig.len();
            }
            2 => {
                b.populated_parents += 1;
                let (enc, p) = cur.read_vec_with_prefix()?;
                b.rest_framing += p;
                b.parent_enc_keys += enc.len();
                b.keys += enc.len();

                let (ph, p) = cur.read_vec_with_prefix()?;
                b.rest_framing += p;
                b.rest_lifetimes_and_hashes += ph.len();

                let (unmerged, p) = cur.read_vec_with_prefix()?;
                b.rest_framing += p;
                b.rest_unmerged_leaves += unmerged.len();
                b.unmerged_leaf_refs += unmerged.len() / 4;
            }
            other => return Err(err(format!("unexpected node_type {other}"))),
        }
    }

    let sum = b.keys + b.credentials + b.signatures + b.rest_total();
    if sum != b.total_bytes {
        return Err(err(format!(
            "RatchetTree byte accounting mismatch: {sum} != {}",
            b.total_bytes
        )));
    }
    Ok(b)
}

#[derive(Debug, Default, Clone)]
pub(crate) struct GroupInfoBreakdown {
    pub(crate) total_bytes: usize,
    pub(crate) keys: usize,
    pub(crate) credentials: usize,
    pub(crate) signatures: usize,
    pub(crate) rest: usize,
}

pub(crate) fn dissect_group_info(raw: &[u8]) -> Result<GroupInfoBreakdown, Box<dyn Error>> {
    let mut b = GroupInfoBreakdown {
        total_bytes: raw.len(),
        ..Default::default()
    };
    let mut cur = WireCursor::new(raw);
    let _ver = cur.read_u16()?;
    let fmt = cur.read_u16()?;
    if fmt != 0x0004 {
        return Err(err(format!(
            "expected GroupInfo wire format 0x0004, got 0x{fmt:04x}"
        )));
    }
    b.rest += 4;

    let _ctx_ver = cur.read_u16()?;
    let _suite = cur.read_u16()?;
    b.rest += 4;
    let (gid, p) = cur.read_vec_with_prefix()?;
    b.rest += p + gid.len();
    let _epoch = cur.read_u64()?;
    b.rest += 8;
    let (th, p) = cur.read_vec_with_prefix()?;
    b.rest += p + th.len();
    let (cth, p) = cur.read_vec_with_prefix()?;
    b.rest += p + cth.len();
    let (ctx_ext, p) = cur.read_vec_with_prefix()?;
    b.rest += p + ctx_ext.len();

    let (gi_ext, p) = cur.read_vec_with_prefix()?;
    b.rest += p;
    let mut ext_cur = WireCursor::new(gi_ext);
    while !ext_cur.is_empty() {
        let ext_type = ext_cur.read_u16()?;
        b.rest += 2;
        let (ext_data, ep) = ext_cur.read_vec_with_prefix()?;
        b.rest += ep;
        if ext_type == 0x0004 {
            let mut inner = WireCursor::new(ext_data);
            let (pub_key, kp) = inner.read_vec_with_prefix()?;
            if !inner.is_empty() {
                return Err(err("trailing bytes in external_pub extension"));
            }
            b.keys += pub_key.len();
            b.rest += kp;
        } else if ext_type == GROUP_STATEMENTS_EXTENSION_TYPE {
            let parts = decode_group_statements(ext_data);
            let mut ext_keys = 0usize;
            let mut ext_sigs = 0usize;
            let mut seen_proof_devices = HashSet::new();
            if let Some(st) = parts.roles() {
                ext_sigs += st.signature.len();
                if let Ok(signer) = st.roles_signer()
                    && seen_proof_devices.insert(signer)
                    && let Some(proof) = parts.proof_of(signer)
                {
                    ext_keys += proof.signing_pubkey.len() + proof.root_pubkey.len();
                    ext_sigs += proof.certificate.len();
                }
            }
            if let Some(st) = parts.join_rule() {
                ext_sigs += st.signature.len();
                if let Ok(signer) = st.join_rule_signer()
                    && seen_proof_devices.insert(signer)
                    && let Some(proof) = parts.proof_of(signer)
                {
                    ext_keys += proof.signing_pubkey.len() + proof.root_pubkey.len();
                    ext_sigs += proof.certificate.len();
                }
            }
            if let Some(st) = parts.community_grant() {
                ext_sigs += st.signature.len();
            }
            for rev in parts.revocations() {
                ext_keys += rev.root_pubkey.len();
                ext_sigs += rev.signature.len();
            }
            b.keys += ext_keys;
            b.signatures += ext_sigs;
            b.rest += ext_data.len().saturating_sub(ext_keys + ext_sigs);
        } else {
            b.rest += ext_data.len();
        }
    }

    let (conf_tag, p) = cur.read_vec_with_prefix()?;
    b.rest += p + conf_tag.len();
    let _signer = cur.read_u32()?;
    b.rest += 4;
    let (sig, p) = cur.read_vec_with_prefix()?;
    b.rest += p;
    b.signatures += sig.len();

    if !cur.is_empty() {
        return Err(err("trailing bytes after GroupInfo"));
    }
    let sum = b.keys + b.credentials + b.signatures + b.rest;
    if sum != b.total_bytes {
        return Err(err(format!(
            "GroupInfo byte accounting mismatch: {sum} != {}",
            b.total_bytes
        )));
    }
    Ok(b)
}

#[derive(Debug, Default, Clone)]
pub(crate) struct WelcomeBreakdown {
    pub(crate) total_bytes: usize,
    pub(crate) kem_outputs: usize,
    pub(crate) rest: usize,
}

pub(crate) fn dissect_welcome(raw: &[u8]) -> Result<WelcomeBreakdown, Box<dyn Error>> {
    let mut b = WelcomeBreakdown {
        total_bytes: raw.len(),
        ..Default::default()
    };
    let mut cur = WireCursor::new(raw);
    let _ver = cur.read_u16()?;
    let fmt = cur.read_u16()?;
    if fmt != 0x0003 {
        return Err(err(format!(
            "expected Welcome wire format 0x0003, got 0x{fmt:04x}"
        )));
    }
    let _suite = cur.read_u16()?;
    b.rest += 6;
    let (secrets, sp) = cur.read_vec_with_prefix()?;
    b.rest += sp;
    let mut sc = WireCursor::new(secrets);
    while !sc.is_empty() {
        let (kp_ref, p1) = sc.read_vec_with_prefix()?;
        let (kem_out, p2) = sc.read_vec_with_prefix()?;
        let (ct, p3) = sc.read_vec_with_prefix()?;
        b.kem_outputs += kem_out.len();
        b.rest += p1 + kp_ref.len() + p2 + p3 + ct.len();
    }
    let (enc_gi, ep) = cur.read_vec_with_prefix()?;
    b.rest += ep + enc_gi.len();
    if !cur.is_empty() {
        return Err(err("trailing bytes after Welcome"));
    }
    if b.kem_outputs + b.rest != b.total_bytes {
        return Err(err("Welcome byte accounting mismatch"));
    }
    Ok(b)
}

#[derive(Debug, Default, Clone)]
pub(crate) struct CommitWireStats {
    pub(crate) total_bytes: usize,
    pub(crate) has_update_path: bool,
    pub(crate) update_path_nodes: usize,
    pub(crate) encrypted_path_secrets: usize,
}

pub(crate) fn inspect_commit_stats(raw: &[u8]) -> Result<CommitWireStats, Box<dyn Error>> {
    let mut stats = CommitWireStats {
        total_bytes: raw.len(),
        ..Default::default()
    };
    let mut cur = WireCursor::new(raw);
    let _ver = cur.read_u16()?;
    let fmt = cur.read_u16()?;
    if fmt != 0x0001 {
        return Err(err(format!(
            "expected PublicMessage Commit (0x0001), got 0x{fmt:04x}"
        )));
    }
    let _ = cur.read_vec_with_prefix()?; // group_id
    let _ = cur.read_u64()?; // epoch
    let sender_type = cur.read_u8()?;
    if sender_type == 1 || sender_type == 2 {
        let _ = cur.read_u32()?;
    }
    let _ = cur.read_vec_with_prefix()?; // authenticated_data
    let content_type = cur.read_u8()?;
    if content_type != 3 {
        return Err(err(format!(
            "expected Commit content_type 3, got {content_type}"
        )));
    }
    let _ = cur.read_vec_with_prefix()?; // proposals
    match cur.read_u8()? {
        0 => {}
        1 => {
            stats.has_update_path = true;
            let _ = cur.read_vec_with_prefix()?; // enc_key
            let _ = cur.read_vec_with_prefix()?; // sig_key
            let _ = cur.read_u16()?; // cred_type
            let _ = cur.read_vec_with_prefix()?; // cred_id
            for _ in 0..5 {
                let _ = cur.read_vec_with_prefix()?; // capabilities
            }
            match cur.read_u8()? {
                1 => {
                    let _ = cur.read_exact(16)?;
                }
                2 => {}
                3 => {
                    let _ = cur.read_vec_with_prefix()?;
                }
                other => return Err(err(format!("unexpected UpdatePath leaf source {other}"))),
            }
            let _ = cur.read_vec_with_prefix()?; // leaf extensions
            let _ = cur.read_vec_with_prefix()?; // leaf signature

            let (nodes, _) = cur.read_vec_with_prefix()?;
            let mut nc = WireCursor::new(nodes);
            while !nc.is_empty() {
                stats.update_path_nodes += 1;
                let _ = nc.read_vec_with_prefix()?; // enc_key
                let (cts, _) = nc.read_vec_with_prefix()?;
                let mut cc = WireCursor::new(cts);
                while !cc.is_empty() {
                    stats.encrypted_path_secrets += 1;
                    let _ = cc.read_vec_with_prefix()?; // kem_output
                    let _ = cc.read_vec_with_prefix()?; // ciphertext
                }
            }
        }
        other => return Err(err(format!("unexpected optional<UpdatePath> {other}"))),
    }
    let _ = cur.read_vec_with_prefix()?; // signature
    let _ = cur.read_vec_with_prefix()?; // confirmation_tag
    if sender_type == 1 {
        let _ = cur.read_vec_with_prefix()?; // membership_tag
    }
    if !cur.is_empty() {
        return Err(err("trailing bytes after PublicMessage Commit"));
    }
    Ok(stats)
}
