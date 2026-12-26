//! What a member decides about each kind of commit: who may commit, who may join by itself, and whose
//! certificate is needed.
//!
//! Each row is a real commit in a real group. The decision uses the commit, the group's leaves and the
//! two statements in force. What only this device remembers comes in where the rows say so. Members
//! that decide differently can no longer read each other, so a change to a row splits the members
//! between two releases. The server decides by the same function, so it has to read the same facts from
//! each commit as a member.

use CommitRefusal::{
    CommitNotAllowed, JoinNamesOtherStatements, JoinNotPermitted, JoinerNotCertified,
};
use bba_crypto::{
    AgentIdentity, AllowedCommit, CarriedParts, CommitFacts, CommitLeaf, CommitRefusal,
    CommunityGrant, CommunityGrantGives, CommunityRule, CommunityRuleAdmits, CryptoError,
    DeviceKey, DeviceKeyHashes, DeviceProof, ExpectedMlsDeviceIdentity, GroupAdminRole,
    GroupJoinRule, GroupLinkProof, GroupRoles, GroupStatementNames, GroupView, JoinSetting,
    JoinerShows, MlsAgentClient, MlsGroup, MlsPart, PROTOCOL_VERSION, RootIdentity,
    SignedGroupStatement, SigningDevice, StagedExternalCommit, StatementsInForce,
    check_group_commit, inspect_and_verify_external_commit, inspect_and_verify_member_commit,
    sha384,
};
use bba_proto::{CipherSuiteId, WIRE_RIGHT_MANAGE_SPACES};

type TestResult = Result<(), Box<dyn std::error::Error>>;

const GROUP: u64 = 77;
const OWNER: u64 = 1;
const ADMIN: u64 = 2;
const MEMBER: u64 = 3;
/// Agents that aren't in the group. The roles name the first one as an admin.
const ADMIN_OUTSIDE: u64 = 4;
const NEW: u64 = 5;
const STAFF_SIGNER: u64 = 6;
const UNLISTED_SIGNER: u64 = 7;

fn root_of(agent_id: u64) -> Result<RootIdentity, CryptoError> {
    RootIdentity::from_seed([agent_id as u8; 32])
}

fn identity(agent_id: u64) -> Result<AgentIdentity, CryptoError> {
    Ok(AgentIdentity::of(
        agent_id,
        root_of(agent_id)?.public_key_bytes(),
    ))
}

/// The same agent as somebody shows it with another Root key.
fn another_identity(agent_id: u64) -> Result<AgentIdentity, CryptoError> {
    Ok(AgentIdentity::of(
        agent_id,
        root_of(200)?.public_key_bytes(),
    ))
}

struct Device {
    id: SigningDevice,
    signer: RootIdentity,
    client: MlsAgentClient,
}

impl Device {
    fn new(agent_id: u64, device_id: u64) -> Result<Self, CryptoError> {
        Self::with_key(agent_id, device_id, 100 + device_id as u8)
    }

    fn with_key(agent_id: u64, device_id: u64, seed: u8) -> Result<Self, CryptoError> {
        let signer = RootIdentity::from_seed([seed; 32])?;
        Ok(Self {
            id: SigningDevice {
                agent_id,
                device_id,
            },
            client: MlsAgentClient::new_bound(agent_id, device_id, &signer)?,
            signer,
        })
    }

    fn expected(&self) -> ExpectedMlsDeviceIdentity {
        ExpectedMlsDeviceIdentity {
            agent_id: self.id.agent_id,
            device_id: self.id.device_id,
            device_signing_pubkey: self.signer.public_key_bytes().to_vec(),
        }
    }

    fn proof_under(&self, root: &RootIdentity) -> Result<DeviceProof, CryptoError> {
        let signing_pubkey = self.signer.public_key_bytes().to_vec();
        let hpke_suite = CipherSuiteId::HpkeXwingChaCha20Poly1305;
        let keys = DeviceKeyHashes::of_keys(&signing_pubkey, hpke_suite, b"hpke key");
        Ok(DeviceProof {
            device: self.id,
            signing_pubkey,
            hpke_suite,
            hpke_pubkey_sha384: sha384(b"hpke key"),
            root_pubkey: root.public_key_bytes().to_vec(),
            protocol_version: PROTOCOL_VERSION,
            signature_suite: CipherSuiteId::MlDsa87,
            certificate: root.certify_device_keys(&keys)?,
        })
    }

    fn proof(&self) -> Result<DeviceProof, CryptoError> {
        self.proof_under(&root_of(self.id.agent_id)?)
    }

    /// The proof with a certificate that is for other keys.
    fn proof_without_a_valid_certificate(&self) -> Result<DeviceProof, CryptoError> {
        Ok(DeviceProof {
            hpke_pubkey_sha384: sha384(b"another hpke key"),
            ..self.proof()?
        })
    }
}

/// The statements that are in force for one row.
struct Statements {
    roles: (GroupRoles, SignedGroupStatement),
    join_rule: Option<(GroupJoinRule, SignedGroupStatement)>,
}

impl Statements {
    fn new(row: &Row) -> Result<Self, CryptoError> {
        let signer = Device::new(OWNER, 11)?;
        let admin = |agent_id| -> Result<_, CryptoError> {
            Ok(GroupAdminRole {
                agent: identity(agent_id)?,
                rights: WIRE_RIGHT_MANAGE_SPACES,
            })
        };
        let roles = GroupRoles {
            group_id: GROUP,
            number: 4,
            owner: identity(OWNER)?,
            signer_device_id: signer.id.device_id,
            admins: vec![admin(ADMIN)?, admin(ADMIN_OUTSIDE)?],
            community_rule: row.community.map(|admits| CommunityRule {
                community_id: 60,
                admits,
                number: row.community_number,
                staff: row.community_staff.clone(),
            }),
        };
        let join_rule = |setting| -> Result<_, CryptoError> {
            let rule = GroupJoinRule {
                group_id: GROUP,
                number: 9,
                signer: signer.id,
                setting,
                links: row.links.clone(),
            };
            let signed = rule.sign(&signer.signer)?;
            Ok((rule, signed))
        };
        Ok(Self {
            roles: (roles.clone(), roles.sign(&signer.signer)?),
            join_rule: row.setting.map(join_rule).transpose()?,
        })
    }

    fn in_force(&self) -> StatementsInForce<'_> {
        StatementsInForce {
            roles: (&self.roles.0, &self.roles.1),
            join_rule: self.join_rule.as_ref().map(|(rule, signed)| (rule, signed)),
        }
    }

    fn names(&self) -> GroupStatementNames {
        self.in_force().names()
    }
}

/// One commit, what the group and this device hold, and what is decided.
struct Row {
    what: &'static str,
    /// The join rule's setting. `None`: no join rule is in force.
    setting: Option<JoinSetting>,
    links: Vec<[u8; 48]>,
    community: Option<CommunityRuleAdmits>,
    community_number: u64,
    community_staff: Vec<AgentIdentity>,
    named_in_group: Option<AgentIdentity>,
    remembered: Option<AgentIdentity>,
    decision: Result<AllowedCommit, CommitRefusal>,
}

fn row(what: &'static str, decision: Result<AllowedCommit, CommitRefusal>) -> Row {
    Row {
        what,
        setting: Some(JoinSetting::InviteOnly),
        links: Vec::new(),
        community: None,
        community_number: 1,
        community_staff: Vec::new(),
        named_in_group: None,
        remembered: None,
        decision,
    }
}

/// The commit is applied, and these agents are new.
fn allowed(what: &'static str, joined: &[AgentIdentity]) -> Row {
    row(
        what,
        Ok(AllowedCommit {
            joined: joined.to_vec(),
            left: Vec::new(),
            other_root_key: Vec::new(),
        }),
    )
}

fn refused(what: &'static str, why: CommitRefusal) -> Row {
    row(what, Err(why))
}

impl Row {
    fn remembering(self, agent: AgentIdentity) -> Self {
        Self {
            remembered: Some(agent),
            ..self
        }
    }

    /// The reader is told that this agent's Root key is another one than it remembers.
    fn names_other_root_key(mut self, agent_id: u64) -> Self {
        if let Ok(allowed) = &mut self.decision {
            allowed.other_root_key.push(agent_id);
        }
        self
    }

    fn check(
        &self,
        mut commit: impl FnMut(&Statements) -> Result<CommitFacts, CryptoError>,
    ) -> TestResult {
        let statements = Statements::new(self)?;
        let facts = commit(&statements)?;
        let of = |known: Option<AgentIdentity>| {
            move |agent_id| known.filter(|agent| agent.agent_id == agent_id)
        };
        let decided = check_group_commit(
            &facts,
            &GroupView {
                statements: statements.in_force(),
                named_in_group: &of(self.named_in_group),
                remembered: &of(self.remembered),
            },
        );
        assert_eq!(decided, self.decision, "{}", self.what);
        Ok(())
    }
}

/// The group owner, an admin and a member, one device each, with their copies of one group.
struct Group {
    seats: [(Device, MlsGroup); 3],
    info: Vec<u8>,
    tree: Vec<u8>,
}

const BY_OWNER: usize = 0;
const BY_ADMIN: usize = 1;
const BY_MEMBER: usize = 2;

fn key_of(_: u64, device_id: u64) -> Option<Vec<u8>> {
    let signer = RootIdentity::from_seed([100 + device_id as u8; 32]).ok()?;
    Some(signer.public_key_bytes().to_vec())
}

impl Group {
    fn new() -> Result<Self, CryptoError> {
        let mut owner = Device::new(OWNER, 11)?;
        let mut admin = Device::new(ADMIN, 21)?;
        let mut member = Device::new(MEMBER, 31)?;
        let mut group = owner.client.create_group_for_ds()?;
        let packages = [
            admin.client.create_key_package_bytes(false)?,
            member.client.create_key_package_bytes(false)?,
        ];
        let added = owner.client.stage_add_members_from_key_package_bytes(
            &mut group,
            &[
                (&packages[0], &admin.expected()),
                (&packages[1], &member.expected()),
            ],
        )?;
        owner.client.merge_pending_commit(&mut group)?;
        let tree = added.ratchet_tree_bytes;
        let join = |device: &mut Device, welcome: &[u8]| {
            device
                .client
                .join_from_welcome_bytes(welcome, Some(&tree), key_of)?
                .into_group()
        };
        let admins_group = join(&mut admin, &added.per_target_welcomes[0])?;
        let members_group = join(&mut member, &added.per_target_welcomes[1])?;
        Ok(Self {
            seats: [
                (owner, group),
                (admin, admins_group),
                (member, members_group),
            ],
            info: added.group_info_bytes,
            tree,
        })
    }

    /// Another member reads the commit, and the server reads the same from it.
    fn read(
        &self,
        by: usize,
        [commit, new_info, new_tree]: [&[u8]; 3],
    ) -> Result<CommitFacts, CryptoError> {
        let (reader, group) = &self.seats[if by == BY_MEMBER { BY_OWNER } else { BY_MEMBER }];
        let facts = reader.client.inspect_commit_at(group, commit, None)?;
        let at_the_server = inspect_and_verify_member_commit(
            &self.info,
            Some(&self.tree),
            commit,
            new_info,
            Some(new_tree),
            &self.seats[by].0.expected(),
        )?;
        assert_eq!(at_the_server.facts, facts);
        Ok(facts)
    }

    /// The same for a device that joins by itself.
    fn read_join(
        &self,
        device: &Device,
        staged: &StagedExternalCommit,
    ) -> Result<CommitFacts, CryptoError> {
        let (reader, group) = &self.seats[BY_MEMBER];
        let facts = (reader.client).inspect_commit_at(group, &staged.commit_bytes, None)?;
        let at_the_server = inspect_and_verify_external_commit(
            &self.info,
            Some(&self.tree),
            &staged.commit_bytes,
            &staged.group_info_bytes,
            Some(&staged.ratchet_tree_bytes),
            &device.expected(),
        )?;
        assert_eq!(at_the_server.facts, facts);
        Ok(facts)
    }

    /// A member adds a device.
    fn add(
        &mut self,
        by: usize,
        device: &Device,
        commit: Vec<MlsPart>,
    ) -> Result<CommitFacts, CryptoError> {
        let package = device.client.create_key_package_bytes(false)?;
        let carried = CarriedParts {
            commit,
            ..CarriedParts::default()
        };
        let (committer, group) = &mut self.seats[by];
        let staged = committer.client.stage_add_members_carrying(
            group,
            &[(&package, &device.expected())],
            &carried,
        )?;
        committer.client.clear_pending_commit(group)?;
        let new_tree = &staged.ratchet_tree_bytes;
        self.read(
            by,
            [&staged.commit_bytes, &staged.group_info_bytes, new_tree],
        )
    }

    /// The leaf that this device would get.
    fn leaf_of(&mut self, device: &Device) -> Result<CommitLeaf, CryptoError> {
        let package = device.client.create_key_package_bytes(false)?;
        let (admin, group) = &mut self.seats[BY_ADMIN];
        let staged = (admin.client)
            .stage_add_members_from_key_package_bytes(group, &[(&package, &device.expected())])?;
        admin.client.clear_pending_commit(group)?;
        let (reader, group) = &self.seats[BY_OWNER];
        let facts = (reader.client).inspect_commit_at(group, &staged.commit_bytes, None)?;
        Ok(facts.added[0].clone())
    }

    /// A member removes devices, or nobody.
    fn remove(
        &mut self,
        by: usize,
        devices: &[(u64, u64)],
        commit: Vec<MlsPart>,
    ) -> Result<CommitFacts, CryptoError> {
        let carried = CarriedParts {
            commit,
            ..CarriedParts::default()
        };
        let (committer, group) = &mut self.seats[by];
        let staged = committer
            .client
            .stage_remove_device_leaves_carrying(group, devices, &carried)?;
        committer.client.clear_pending_commit(group)?;
        let new_tree = &staged.ratchet_tree_bytes;
        self.read(
            by,
            [&staged.commit_bytes, &staged.group_info_bytes, new_tree],
        )
    }

    /// A device joins by itself, as `hgy` does it.
    fn join(&self, device: &Device, shows: JoinerShows) -> Result<CommitFacts, CryptoError> {
        let staged = device.client.stage_external_commit_showing(
            &self.info,
            Some(&self.tree),
            key_of,
            shows,
            Vec::new(),
        )?;
        self.read_join(device, &staged)
    }

    /// A device joins by itself with exactly these parts.
    fn join_carrying(
        &self,
        device: &Device,
        commit: Vec<MlsPart>,
    ) -> Result<CommitFacts, CryptoError> {
        let staged = device.client.stage_external_commit_carrying(
            &self.info,
            Some(&self.tree),
            key_of,
            &CarriedParts {
                commit,
                ..CarriedParts::default()
            },
        )?;
        self.read_join(device, &staged)
    }
}

#[test]
fn only_the_group_owner_and_the_admins_commit_as_members() -> TestResult {
    let mut group = Group::new()?;
    let new = Device::new(NEW, 51)?;
    let new_id = identity(NEW)?;
    let names_new = || MlsPart::AddedAgents(vec![new_id]);
    let proof_of = |device: Device| device.proof().map(MlsPart::DeviceProof);
    let owners_proof = proof_of(Device::new(OWNER, 11)?)?;
    let admins_proof = proof_of(Device::new(ADMIN, 21)?)?;
    let members_proof = proof_of(Device::new(MEMBER, 31)?)?;

    allowed("the group owner adds a new agent", &[new_id])
        .check(|_| group.add(BY_OWNER, &new, vec![owners_proof.clone(), names_new()]))?;
    let mut leaves = allowed("an admin removes an agent's only device", &[]);
    if let Ok(allowed) = &mut leaves.decision {
        allowed.left.push(OWNER);
    }
    leaves.check(|_| group.remove(BY_ADMIN, &[(OWNER, 11)], vec![admins_proof.clone()]))?;
    refused("an admin without a proof", CommitNotAllowed)
        .check(|_| group.add(BY_ADMIN, &new, vec![names_new()]))?;
    let without_certificate = Device::new(ADMIN, 21)?.proof_without_a_valid_certificate()?;
    refused(
        "an admin's device without a valid certificate",
        CommitNotAllowed,
    )
    .check(|_| {
        let proof = MlsPart::DeviceProof(without_certificate.clone());
        group.add(BY_ADMIN, &new, vec![proof, names_new()])
    })?;
    let another_root = Device::new(ADMIN, 21)?.proof_under(&root_of(200)?)?;
    refused(
        "an admin's device with a certificate of another Root key",
        CommitNotAllowed,
    )
    .check(|_| {
        let proof = MlsPart::DeviceProof(another_root.clone());
        group.remove(BY_ADMIN, &[], vec![proof])
    })?;
    refused("a member that is no admin", CommitNotAllowed)
        .check(|_| group.add(BY_MEMBER, &new, vec![members_proof.clone(), names_new()]))?;
    refused(
        "an admin's add that doesn't name the Root key of the new agent",
        CommitNotAllowed,
    )
    .check(|_| group.add(BY_ADMIN, &new, vec![admins_proof.clone()]))?;
    let named = another_identity(NEW)?;
    allowed(
        "an add names another Root key than this device remembers",
        &[named],
    )
    .remembering(new_id)
    .names_other_root_key(NEW)
    .check(|_| {
        let names = MlsPart::AddedAgents(vec![named]);
        group.add(BY_ADMIN, &new, vec![admins_proof.clone(), names])
    })?;
    // A name counts only for an agent that had no leaf.
    let members_second = Device::new(MEMBER, 32)?;
    let wrong_name = another_identity(MEMBER)?;
    allowed(
        "a second device of a member, with another Root key named for the member",
        &[],
    )
    .check(|_| {
        let names = MlsPart::AddedAgents(vec![wrong_name]);
        group.add(BY_ADMIN, &members_second, vec![admins_proof.clone(), names])
    })?;
    // One commit takes the last leaf of an agent and adds its new device.
    allowed("an agent's only device is replaced in one commit", &[]).check(|_| {
        let proof = vec![admins_proof.clone()];
        let gone = group.remove(BY_ADMIN, &[(OWNER, 11)], proof.clone())?;
        let mut facts = group.add(BY_ADMIN, &Device::new(OWNER, 12)?, proof)?;
        facts.removed = gone.removed;
        Ok(facts)
    })
}

#[test]
fn a_device_of_an_agent_in_the_group_joins_with_its_old_key_or_a_certificate() -> TestResult {
    let mut group = Group::new()?;
    let again = Device::new(MEMBER, 31)?;
    let second = Device::new(MEMBER, 32)?;
    let member = identity(MEMBER)?;
    let names_only = |statements: &Statements| JoinerShows {
        statements: statements.names(),
        proof: None,
        permission: Vec::new(),
    };
    let certified = |statements: &Statements, device: &Device| -> Result<_, CryptoError> {
        Ok(JoinerShows {
            proof: Some(device.proof()?),
            ..names_only(statements)
        })
    };

    allowed("a device puts itself back without a certificate", &[])
        .check(|statements| group.join(&again, names_only(statements)))?;
    refused(
        "a device puts itself back and shows nothing",
        JoinNamesOtherStatements,
    )
    .check(|_| group.join_carrying(&again, Vec::new()))?;
    refused(
        "the key in the commit didn't make the two leaves",
        JoinerNotCertified,
    )
    .check(|statements| {
        let key = DeviceKey {
            device: again.id,
            signing_pubkey: second.signer.public_key_bytes().to_vec(),
        };
        let names = MlsPart::StatementNames(statements.names());
        group.join_carrying(&again, vec![names, MlsPart::DeviceKey(key)])
    })?;
    // Neither `hgy` nor the server lets two keys have one device ID. So the leaf that goes is put into
    // the facts of an honest join.
    let leaf_of_other_key = group.leaf_of(&Device::with_key(MEMBER, 31, 150)?)?;
    refused(
        "a device with this ID but another key made the leaf that goes",
        JoinerNotCertified,
    )
    .check(|statements| {
        let mut facts = group.join(&again, names_only(statements))?;
        facts.removed = vec![leaf_of_other_key.clone()];
        Ok(facts)
    })?;
    refused(
        "a device puts itself back and names other statements",
        JoinNamesOtherStatements,
    )
    .check(|statements| {
        let mut shows = names_only(statements);
        shows.statements.roles_number -= 1;
        group.join(&again, shows)
    })?;

    allowed("a second device with a certificate", &[])
        .remembering(member)
        .check(|statements| group.join(&second, certified(statements, &second)?))?;
    // Nobody named the agent's Root key and this device doesn't remember one.
    allowed("the same, of an agent never met", &[])
        .check(|statements| group.join(&second, certified(statements, &second)?))?;
    refused("a second device without a certificate", JoinerNotCertified)
        .check(|statements| group.join(&second, names_only(statements)))?;
    let mut no_rule = allowed("no join rule is in force", &[]);
    no_rule.setting = None;
    no_rule.check(|statements| {
        let names = statements.names();
        assert_eq!(
            (names.join_rule_number, names.join_rule_sha384),
            (0, [0; 48])
        );
        group.join(&second, certified(statements, &second)?)
    })?;

    // Which Root key counts: the one that the group named, then the one that this device remembers.
    let mut other_memory = allowed(
        "the group named the Root key, and this device remembers another one",
        &[],
    )
    .remembering(another_identity(MEMBER)?)
    .names_other_root_key(MEMBER);
    other_memory.named_in_group = Some(member);
    other_memory.check(|statements| group.join(&second, certified(statements, &second)?))?;
    let mut other_name = refused(
        "a certificate of another Root key than the group named",
        JoinerNotCertified,
    );
    other_name.named_in_group = Some(another_identity(MEMBER)?);
    other_name.check(|statements| group.join(&second, certified(statements, &second)?))?;
    refused(
        "a certificate of another Root key than this device remembers",
        JoinerNotCertified,
    )
    .remembering(another_identity(MEMBER)?)
    .check(|statements| group.join(&second, certified(statements, &second)?))?;

    let outside = Device::new(ADMIN_OUTSIDE, 41)?;
    let outside_id = identity(ADMIN_OUTSIDE)?;
    allowed("an admin that has no device in the group", &[outside_id])
        .check(|statements| group.join(&outside, certified(statements, &outside)?))?;
    refused(
        "the same, with a certificate of another Root key than the roles name",
        JoinerNotCertified,
    )
    .check(|statements| {
        let mut shows = names_only(statements);
        shows.proof = Some(outside.proof_under(&root_of(200)?)?);
        group.join(&outside, shows)
    })
}

#[test]
fn a_new_agent_joins_by_the_join_rule_a_link_or_the_community_rule() -> TestResult {
    let group = Group::new()?;
    let new = Device::new(NEW, 51)?;
    let new_id = identity(NEW)?;
    let shows = |statements: &Statements, proof: DeviceProof| JoinerShows {
        statements: statements.names(),
        proof: Some(proof),
        permission: Vec::new(),
    };

    for (setting, is_open) in [
        (JoinSetting::Open, true),
        (JoinSetting::StreamOpen, true),
        (JoinSetting::StreamPaidSubscription, true),
        (JoinSetting::InviteOnly, false),
        (JoinSetting::RequestToJoin, false),
        (JoinSetting::StreamApprovalRequired, false),
    ] {
        let mut by_setting = if is_open {
            allowed("an open group", &[new_id])
        } else {
            refused("a group that isn't open", JoinNotPermitted)
        };
        by_setting.setting = Some(setting);
        by_setting.check(|statements| group.join(&new, shows(statements, new.proof()?)))?;
    }
    let open = |row: Row| Row {
        setting: Some(JoinSetting::Open),
        ..row
    };
    open(refused(
        "an open group, without a valid certificate",
        JoinerNotCertified,
    ))
    .check(|statements| {
        let proof = new.proof_without_a_valid_certificate()?;
        group.join(&new, shows(statements, proof))
    })?;
    open(refused(
        "an open group, and the join names no statements",
        JoinNamesOtherStatements,
    ))
    .check(|_| group.join_carrying(&new, vec![MlsPart::DeviceProof(new.proof()?)]))?;
    open(refused(
        "an open group, and the join names another join rule",
        JoinNamesOtherStatements,
    ))
    .check(|statements| {
        let mut shows = shows(statements, new.proof()?);
        shows.statements.join_rule_sha384 = [7; 48];
        group.join(&new, shows)
    })?;

    let link = RootIdentity::from_seed([90; 32])?;
    let ended_link = RootIdentity::from_seed([91; 32])?;
    let by_link = |row: Row| Row {
        links: vec![sha384(link.public_key_bytes())],
        ..row
    };
    let with_link = |statements: &Statements, proof, key: &RootIdentity, device_id| {
        let signed = GroupLinkProof::sign(key, GROUP, &new_id, device_id)?;
        group.join(
            &new,
            JoinerShows {
                permission: vec![MlsPart::LinkProof(signed)],
                ..shows(statements, proof)
            },
        )
    };
    by_link(allowed("a link", &[new_id]))
        .check(|statements| with_link(statements, new.proof()?, &link, 51))?;
    by_link(refused(
        "a link, without a valid certificate",
        JoinerNotCertified,
    ))
    .check(|statements| {
        let proof = new.proof_without_a_valid_certificate()?;
        with_link(statements, proof, &link, 51)
    })?;
    by_link(refused(
        "a link that the join rule doesn't name",
        JoinNotPermitted,
    ))
    .check(|statements| with_link(statements, new.proof()?, &ended_link, 51))?;
    by_link(refused(
        "a link's signature for another device",
        JoinNotPermitted,
    ))
    .check(|statements| with_link(statements, new.proof()?, &link, 52))?;

    for (admits, lets_in) in [
        (CommunityRuleAdmits::Members, true),
        (CommunityRuleAdmits::Staff, false),
        (CommunityRuleAdmits::Badge(5), false),
    ] {
        let mut by_community = if lets_in {
            allowed("a community rule for every member", &[new_id])
        } else {
            refused(
                "a community rule that asks for a signed grant",
                JoinNotPermitted,
            )
        };
        by_community.community = Some(admits);
        by_community.check(|statements| group.join(&new, shows(statements, new.proof()?)))?;
    }

    open(allowed(
        "a new agent shows another Root key than this device remembers",
        &[new_id],
    ))
    .remembering(another_identity(NEW)?)
    .names_other_root_key(NEW)
    .check(|statements| group.join(&new, shows(statements, new.proof()?)))
}

#[test]
fn a_new_agent_joins_by_a_signed_community_grant() -> TestResult {
    let group = Group::new()?;
    let owner = Device::new(OWNER, 11)?;
    let staff_signer = Device::new(STAFF_SIGNER, 61)?;
    let staff_signer_id = identity(STAFF_SIGNER)?;
    let unlisted = Device::new(UNLISTED_SIGNER, 71)?;
    let new = Device::new(NEW, 51)?;
    let new_id = identity(NEW)?;

    let make_grant = |signer: &Device,
                      community_id: u64,
                      gives: CommunityGrantGives,
                      number: u64,
                      agent: AgentIdentity|
     -> Result<Vec<MlsPart>, CryptoError> {
        let signed = CommunityGrant {
            community_id,
            gives,
            number,
            agent,
            signer: signer.id,
        }
        .sign(&signer.signer)?;
        Ok(vec![
            MlsPart::CommunityGrant(signed),
            MlsPart::DeviceProof(signer.proof()?),
        ])
    };

    let join_with =
        |statements: &Statements, joiner: &Device, proof: DeviceProof, permission: Vec<MlsPart>| {
            group.join(
                joiner,
                JoinerShows {
                    statements: statements.names(),
                    proof: Some(proof),
                    permission,
                },
            )
        };

    let badge_row = |row: Row| Row {
        community: Some(CommunityRuleAdmits::Badge(5)),
        community_number: 2,
        community_staff: vec![staff_signer_id],
        ..row
    };
    let staff_row = |row: Row| Row {
        community: Some(CommunityRuleAdmits::Staff),
        community_number: 2,
        community_staff: vec![staff_signer_id],
        ..row
    };

    staff_row(allowed(
        "owner-signed staff grant at rule number",
        &[new_id],
    ))
    .check(|statements| {
        let parts = make_grant(&owner, 60, CommunityGrantGives::Staff, 2, new_id)?;
        join_with(statements, &new, new.proof()?, parts)
    })?;
    staff_row(allowed(
        "owner-signed staff grant above rule number",
        &[new_id],
    ))
    .check(|statements| {
        let parts = make_grant(&owner, 60, CommunityGrantGives::Staff, 5, new_id)?;
        join_with(statements, &new, new.proof()?, parts)
    })?;
    badge_row(allowed("owner-signed badge grant", &[new_id])).check(|statements| {
        let parts = make_grant(&owner, 60, CommunityGrantGives::Badge(5), 2, new_id)?;
        join_with(statements, &new, new.proof()?, parts)
    })?;
    badge_row(allowed("listed-staff-signed badge grant", &[new_id])).check(|statements| {
        let parts = make_grant(&staff_signer, 60, CommunityGrantGives::Badge(5), 2, new_id)?;
        join_with(statements, &new, new.proof()?, parts)
    })?;
    badge_row(allowed(
        "valid badge grant when this device remembers another Root key for joiner",
        &[new_id],
    ))
    .remembering(another_identity(NEW)?)
    .names_other_root_key(NEW)
    .check(|statements| {
        let parts = make_grant(&owner, 60, CommunityGrantGives::Badge(5), 2, new_id)?;
        join_with(statements, &new, new.proof()?, parts)
    })?;

    badge_row(refused(
        "signed grant without signer proof",
        JoinNotPermitted,
    ))
    .check(|statements| {
        let signed = CommunityGrant {
            community_id: 60,
            gives: CommunityGrantGives::Badge(5),
            number: 2,
            agent: new_id,
            signer: owner.id,
        }
        .sign(&owner.signer)?;
        join_with(
            statements,
            &new,
            new.proof()?,
            vec![MlsPart::CommunityGrant(signed)],
        )
    })?;
    badge_row(refused(
        "signed grant for another community",
        JoinNotPermitted,
    ))
    .check(|statements| {
        let parts = make_grant(&owner, 61, CommunityGrantGives::Badge(5), 2, new_id)?;
        join_with(statements, &new, new.proof()?, parts)
    })?;
    badge_row(refused("signed grant for another badge", JoinNotPermitted)).check(|statements| {
        let parts = make_grant(&owner, 60, CommunityGrantGives::Badge(6), 2, new_id)?;
        join_with(statements, &new, new.proof()?, parts)
    })?;
    badge_row(refused("staff grant under a badge rule", JoinNotPermitted)).check(|statements| {
        let parts = make_grant(&owner, 60, CommunityGrantGives::Staff, 2, new_id)?;
        join_with(statements, &new, new.proof()?, parts)
    })?;
    staff_row(refused("badge grant under a staff rule", JoinNotPermitted)).check(|statements| {
        let parts = make_grant(&owner, 60, CommunityGrantGives::Badge(5), 2, new_id)?;
        join_with(statements, &new, new.proof()?, parts)
    })?;
    badge_row(refused("signed grant for another agent", JoinNotPermitted)).check(|statements| {
        let parts = make_grant(
            &owner,
            60,
            CommunityGrantGives::Badge(5),
            2,
            identity(MEMBER)?,
        )?;
        join_with(statements, &new, new.proof()?, parts)
    })?;
    badge_row(refused(
        "signed grant naming another Root key than the joiner's",
        JoinNotPermitted,
    ))
    .check(|statements| {
        let parts = make_grant(
            &owner,
            60,
            CommunityGrantGives::Badge(5),
            2,
            another_identity(NEW)?,
        )?;
        join_with(statements, &new, new.proof()?, parts)
    })?;
    badge_row(refused(
        "signed grant with a lower number than the rule's",
        JoinNotPermitted,
    ))
    .check(|statements| {
        let parts = make_grant(&owner, 60, CommunityGrantGives::Badge(5), 1, new_id)?;
        join_with(statements, &new, new.proof()?, parts)
    })?;
    badge_row(refused(
        "signed grant by an unlisted signer",
        JoinNotPermitted,
    ))
    .check(|statements| {
        let parts = make_grant(&unlisted, 60, CommunityGrantGives::Badge(5), 2, new_id)?;
        join_with(statements, &new, new.proof()?, parts)
    })?;
    badge_row(refused(
        "valid grant but joiner has no valid certificate",
        JoinerNotCertified,
    ))
    .check(|statements| {
        let parts = make_grant(&owner, 60, CommunityGrantGives::Badge(5), 2, new_id)?;
        join_with(
            statements,
            &new,
            new.proof_without_a_valid_certificate()?,
            parts,
        )
    })?;
    // Staff named in the community rule are bound to the Root key in `roles`: joining with
    // another Root key ends as `JoinerNotCertified`, even with a grant signed for that other key.
    staff_row(refused(
        "listed staff joins with another Root key than the rule names",
        JoinerNotCertified,
    ))
    .check(|statements| {
        let wrong_root = root_of(200)?;
        let wrong_staff_id = AgentIdentity::of(STAFF_SIGNER, wrong_root.public_key_bytes());
        let parts = make_grant(&owner, 60, CommunityGrantGives::Staff, 2, wrong_staff_id)?;
        join_with(
            statements,
            &staff_signer,
            staff_signer.proof_under(&wrong_root)?,
            parts,
        )
    })
}
