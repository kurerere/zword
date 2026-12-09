//! Windows security identifiers, access rights and the wording of a trust
//! refusal. Nothing here calls the operating system, so the rules are
//! tested on every platform.

use anyhow::{Result, bail, ensure};

/// The environment variable that names extra trusted SIDs (the operator
/// override). Read once per process, never from an MCP request.
pub const TRUST_ENV: &str = "ZWORD_TRUST_WINDOWS_SIDS";
/// The `zword-mcp` flag that does the same.
pub const TRUST_FLAG: &str = "--trust-windows-sid";
/// The environment variable that turns strict path trust on.
pub const STRICT_ENV: &str = "ZWORD_STRICT_PATH_TRUST";
/// The `zword` and `zword-mcp` flag that does the same.
pub const STRICT_FLAG: &str = "--strict-path-trust";

/// Whether a value of [`STRICT_ENV`] asks for strict path trust. Only an
/// empty value, `0`, `false`, `no` and `off` do not: a value Zword does not
/// know is read as a request for the stricter mode.
pub fn strict_value(value: &str) -> bool {
    !matches!(
        value.trim().to_ascii_lowercase().as_str(),
        "" | "0" | "false" | "no" | "off"
    )
}

/// The note, said once per process, when a parent folder lets another
/// principal rename or replace what is below it and Zword goes on. It
/// states facts and names the stricter mode; it asks for no change to any
/// access list.
pub fn parents_note(parent: &str, who: &str) -> String {
    format!(
        "\"{parent}\" can be changed by other accounts ({who}), so they could rename or replace folders below it. Zword continues: the store folder and the files it creates are private to your account, and a store folder that is later swapped for another is refused. To refuse such locations instead, use {STRICT_FLAG} or {STRICT_ENV}=1."
    )
}

/// The refusal for a store folder that is not the one recorded.
pub fn substituted_store(path: &str, record: &str) -> String {
    format!(
        "{REFUSAL_MARKER} \"{path}\": this is not the folder Zword recorded as its store at this path (the volume serial number or the file ID differs). Folders above it can be changed by other accounts, so it may have been swapped for another folder; nothing in it is read or written. If you moved, restored or re-created the folder yourself, delete the record \"{record}\" and run again."
    )
}

/// The note when the identity of a store folder cannot be recorded.
pub fn unrecorded_store(path: &str, reason: &str) -> String {
    format!(
        "the identity of the store folder \"{path}\" could not be recorded ({reason}), so a later swap of that folder for another private folder of yours would not be detected."
    )
}

/// Every refusal message starts with this text. The MCP server looks for it
/// to tell a trust refusal from other local I/O failures.
pub const REFUSAL_MARKER: &str = "Windows access-control check refused";

/// `S-1-5-21-...` text of a binary SID; `None` when the bytes are not a
/// revision 1 SID.
pub fn format_sid(sid: &[u8]) -> Option<String> {
    let (authority, sub) = fields(sid)?;
    let mut text = format!("S-1-{authority}");
    for value in sub {
        text.push('-');
        text.push_str(&value.to_string());
    }
    Some(text)
}

fn fields(sid: &[u8]) -> Option<(u64, Vec<u32>)> {
    if sid.len() < 8 || sid[0] != 1 {
        return None;
    }
    let count = sid[1] as usize;
    if count > 15 || sid.len() != 8 + 4 * count {
        return None;
    }
    let authority = sid[2..8]
        .iter()
        .fold(0_u64, |value, byte| (value << 8) | u64::from(*byte));
    let sub = sid[8..]
        .chunks_exact(4)
        .map(|chunk| u32::from_le_bytes([chunk[0], chunk[1], chunk[2], chunk[3]]))
        .collect();
    Some((authority, sub))
}

/// Binary form of `S-1-<authority>-<sub>...` text. Strict: decimal fields
/// only, at least one and at most 15 sub-authorities.
pub fn parse_sid(text: &str) -> Result<Vec<u8>> {
    let mut parts = text.split('-');
    ensure!(
        parts.next().is_some_and(|part| part == "S" || part == "s") && parts.next() == Some("1"),
        "{text:?} is not a SID: expected S-1-..."
    );
    let number = |part: &str, limit: u64| -> Result<u64> {
        ensure!(
            !part.is_empty() && part.len() <= 15 && part.bytes().all(|byte| byte.is_ascii_digit()),
            "{text:?} is not a SID: {part:?} is not a decimal number"
        );
        let value: u64 = part.parse()?;
        ensure!(
            value <= limit,
            "{text:?} is not a SID: {part} is out of range"
        );
        Ok(value)
    };
    let authority = number(parts.next().unwrap_or_default(), 0xffff_ffff_ffff)?;
    let mut sid = vec![1_u8, 0];
    sid.extend_from_slice(&authority.to_be_bytes()[2..]);
    let mut count = 0_u8;
    for part in parts {
        ensure!(
            count < 15,
            "{text:?} is not a SID: too many sub-authorities"
        );
        sid.extend_from_slice(&(number(part, u64::from(u32::MAX))? as u32).to_le_bytes());
        count += 1;
    }
    ensure!(count > 0, "{text:?} is not a SID: no sub-authority");
    sid[1] = count;
    Ok(sid)
}

/// The domain part and the relative identifier of an account-style SID,
/// `S-1-5-21-<a>-<b>-<c>-<rid>`: the form of local and domain users and
/// groups. Every other form (well-known groups, logon sessions `S-1-5-5`,
/// services `S-1-5-80`, app containers `S-1-15-2`, capabilities `S-1-15-3`,
/// Entra `S-1-12-1`, Microsoft accounts `S-1-11-96`, ...) returns `None`.
pub fn account_sid(sid: &[u8]) -> Option<([u32; 3], u32)> {
    let (authority, sub) = fields(sid)?;
    if authority != 5 || sub.len() != 5 || sub[0] != 21 {
        return None;
    }
    let domain = [sub[1], sub[2], sub[3]];
    // S-1-5-21-0-0-0-<n> are reserved identities, not accounts.
    (domain != [0, 0, 0]).then_some((domain, sub[4]))
}

/// The domain part of a domain SID, `S-1-5-21-<a>-<b>-<c>`.
pub fn domain_sid(sid: &[u8]) -> Option<[u32; 3]> {
    let (authority, sub) = fields(sid)?;
    (authority == 5 && sub.len() == 4 && sub[0] == 21).then(|| [sub[1], sub[2], sub[3]])
}

/// What `LookupAccountSid` said about a SID.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Account {
    /// `DOMAIN\name`.
    Named(String),
    /// `ERROR_NONE_MAPPED`: the authoritative "no such account".
    NoneMapped,
    /// Any other failure (for example an unreachable domain controller):
    /// unknown, never treated as absent.
    LookupFailed(u32),
}

/// Whether this computer takes accounts from a directory.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Join {
    /// Neither domain-joined nor Entra-joined or registered.
    Standalone,
    Domain,
    Entra,
    /// A query failed.
    Unknown,
}

/// What the rule says about a principal that holds rights and is not
/// trusted.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Verdict {
    /// An orphaned account SID that no logon on this computer can hold.
    Ignorable,
    Live,
    LookupFailed,
    NotAccountSid,
    Directory,
    JoinUnknown,
    OwnDomain,
    MachineDomainUnknown,
}

/// The rule for a SID that holds rights and is not trusted.
///
/// A token carries only SIDs the local security authority put there: the
/// user and groups of an account it authenticated, well-known SIDs, and
/// session, service, package and capability SIDs. On a computer that is in
/// no domain and no Entra tenant, the only accounts it authenticates are
/// those of the local account database, whose SIDs all start with this
/// computer's own account domain. So an `S-1-5-21-<domain>-<rid>` SID whose
/// domain is another one, and for which the lookup answers "none mapped",
/// cannot be in any token here: it is what a profile copied from another
/// Windows installation leaves behind. (A process that can forge tokens
/// already runs as SYSTEM, which is trusted.)
///
/// Everything else stays refused:
/// - a SID that resolves, or whose lookup failed for another reason;
/// - a SID that is not account-style: tokens hold logon, service,
///   app-container and capability SIDs that map to no account;
/// - any SID on a domain- or Entra-joined (or registered) computer, or when
///   the join state cannot be read: the SID may be a directory account
///   whose controller is unreachable;
/// - a SID of this computer's own account domain (or of the current
///   user's): it is a deleted local account, and on a cloned installation a
///   later local account could be given that relative identifier;
/// - any SID when this computer's account domain cannot be read.
///
/// What remains: if the computer later joins the directory the SID came
/// from, that account becomes live. The rule is evaluated in every process,
/// so Zword then refuses; files written before stay as exposed as the rest
/// of the folder that carries the entry.
pub fn classify(
    sid: &[u8],
    account: &Account,
    join: Join,
    machine_domain: Option<[u32; 3]>,
    user_domain: Option<[u32; 3]>,
) -> Verdict {
    match account {
        Account::Named(_) => return Verdict::Live,
        Account::LookupFailed(_) => return Verdict::LookupFailed,
        Account::NoneMapped => {}
    }
    let Some((domain, _)) = account_sid(sid) else {
        return Verdict::NotAccountSid;
    };
    match join {
        Join::Standalone => {}
        Join::Domain | Join::Entra => return Verdict::Directory,
        Join::Unknown => return Verdict::JoinUnknown,
    }
    let Some(machine) = machine_domain else {
        return Verdict::MachineDomainUnknown;
    };
    if domain == machine || user_domain == Some(domain) {
        return Verdict::OwnDomain;
    }
    Verdict::Ignorable
}

/// Groups too wide to name in the operator override: trusting one of them
/// is the same as turning the check off.
pub fn too_broad_to_trust(sid: &[u8]) -> bool {
    let Some((authority, sub)) = fields(sid) else {
        return true;
    };
    match (authority, sub.as_slice()) {
        // Null, Everyone, Local, Console logon, Creator owner and group.
        (0..=3, _) => true,
        // Dialup, Network, Batch, Interactive, Service, Anonymous, Proxy,
        // Authenticated Users, Restricted, Terminal Server users, Remote
        // interactive, This organization, ... (SYSTEM, LOCAL SERVICE and
        // NETWORK SERVICE are single principals).
        (5, [value]) => !(18..=20).contains(value),
        // Builtin Users and Guests.
        (5, [32, 545 | 546]) => true,
        // Domain Users, Domain Guests, Domain Computers.
        (5, [21, _, _, _, 513..=515]) => true,
        // All application packages, all restricted packages.
        (15, [2, 1 | 2]) => true,
        // Integrity labels are not principals.
        (16, _) => true,
        _ => false,
    }
}

/// The SIDs of the operator override: text separated by commas, semicolons
/// or white space. Fails on anything that is not a SID and on groups too
/// wide to trust.
pub fn parse_trusted_sids(text: &str) -> Result<Vec<Vec<u8>>> {
    let mut sids = Vec::new();
    for part in text
        .split(|c: char| c == ',' || c == ';' || c.is_whitespace())
        .filter(|part| !part.is_empty())
    {
        let part = part.strip_prefix('*').unwrap_or(part);
        let sid = parse_sid(part)?;
        if too_broad_to_trust(&sid) {
            bail!(
                "{part} names a broad built-in group; trusting it would turn the Windows access-control check off. Name the exact account or stale SID instead"
            );
        }
        ensure!(sids.len() < 32, "more than 32 trusted Windows SIDs");
        if !sids.contains(&sid) {
            sids.push(sid);
        }
    }
    Ok(sids)
}

/// The start-up note for an override in effect.
pub fn override_note(sids: &[Vec<u8>]) -> Option<String> {
    if sids.is_empty() {
        return None;
    }
    let list = sids
        .iter()
        .filter_map(|sid| format_sid(sid))
        .collect::<Vec<_>>()
        .join(", ");
    Some(if cfg!(windows) {
        format!(
            "operator override ON ({TRUST_FLAG} / {TRUST_ENV}): the Windows access-control check treats {list} as trusted, like you, SYSTEM and Administrators. Whoever holds such a SID can replace or read Zword's store and output files."
        )
    } else {
        format!(
            "{TRUST_FLAG} / {TRUST_ENV} ({list}) has no effect on this platform: it adjusts the Windows access-control check only."
        )
    })
}

const RIGHTS: [(u32, &str); 12] = [
    (0x0001_0000, "delete"),
    (0x0004_0000, "change permissions"),
    (0x0008_0000, "take ownership"),
    (0x0000_0002, "create files / write data"),
    (0x0000_0004, "create folders / append data"),
    (0x0000_0040, "delete child items"),
    (0x0000_0100, "write attributes"),
    (0x0000_0010, "write extended attributes"),
    (0x0000_0001, "list folder / read data"),
    (0x0000_0020, "traverse / execute"),
    (0x4000_0000, "generic write"),
    (0x8000_0000, "generic read"),
];

/// The rights of an access mask in words.
pub fn describe_rights(mask: u32) -> String {
    const FILE_ALL_ACCESS: u32 = 0x001f_01ff;
    const MODIFY: u32 = 0x0013_01bf;
    const GENERIC_ALL: u32 = 0x1000_0000;
    if mask & GENERIC_ALL != 0 || mask & FILE_ALL_ACCESS == FILE_ALL_ACCESS {
        return format!("full control (access mask 0x{mask:x})");
    }
    if mask & MODIFY == MODIFY {
        return format!("modify: read, write, create and delete (access mask 0x{mask:x})");
    }
    let names: Vec<&str> = RIGHTS
        .iter()
        .filter(|(bit, _)| mask & bit != 0)
        .map(|(_, name)| *name)
        .collect();
    if names.is_empty() {
        format!("access mask 0x{mask:x}")
    } else {
        format!("{} (access mask 0x{mask:x})", names.join(", "))
    }
}

/// The command that removes every access list entry of a SID from a folder
/// or file.
///
/// `icacls <path> /remove "*<SID>"` does it for a SID Windows can name. For
/// a SID that maps to no account it reports success and changes nothing
/// (seen on Windows 11 build 26300), so that case gets the .NET call, which
/// takes the SID as it is and writes only the access list.
pub fn remove_entry_command(path: &str, sid: &str, account: &Account) -> String {
    if *account == Account::NoneMapped {
        format!(
            "$f = Get-Item -LiteralPath '{}'; $a = $f.GetAccessControl('Access'); $a.PurgeAccessRules([System.Security.Principal.SecurityIdentifier]'{sid}'); $f.SetAccessControl($a)",
            path.replace('\'', "''")
        )
    } else {
        format!("icacls \"{path}\" /remove \"*{sid}\"")
    }
}

fn remove_entry_shell(account: &Account) -> &'static str {
    if *account == Account::NoneMapped {
        " in Windows PowerShell (powershell.exe; icacls does not remove an entry whose SID has no account)"
    } else {
        ""
    }
}

/// What a refusal names.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Refusal {
    /// The exact folder or file whose security descriptor was read.
    pub path: String,
    pub sid: String,
    pub account: Account,
    /// The access mask of the entry; `None` when the SID is the owner.
    pub mask: Option<u32>,
    /// The entry applies to items created below, not to the path itself.
    pub inherit_only: bool,
    /// The rule protects against reading too, not only replacement.
    pub confidential: bool,
    pub verdict: Verdict,
    /// The SID of the user running Zword, for the commands.
    pub user_sid: String,
}

impl Refusal {
    /// The SID with its account name, or with why it has none.
    pub fn who(&self) -> String {
        match &self.account {
            Account::Named(name) => format!("{} (account {name})", self.sid),
            Account::NoneMapped => {
                format!("{} (no account on this computer has this SID)", self.sid)
            }
            Account::LookupFailed(code) => format!(
                "{} (the account name could not be looked up: Windows error {code})",
                self.sid
            ),
        }
    }

    fn why_not_ignored(&self) -> Option<&'static str> {
        match self.verdict {
            Verdict::Ignorable | Verdict::Live => None,
            Verdict::LookupFailed => {
                Some("The lookup did not answer, so the SID may be a real account.")
            }
            Verdict::NotAccountSid => Some(
                "It is not an account SID (S-1-5-21-...): a logon session, service, app container or capability can hold such a SID without an account, so it is never ignored automatically.",
            ),
            Verdict::Directory => Some(
                "This computer is joined to a domain or to Microsoft Entra ID (or registered with it), so the SID may be a directory account whose controller cannot be reached now. Ask the administrator before removing it.",
            ),
            Verdict::JoinUnknown => Some(
                "Zword could not read whether this computer is joined to a domain or to Microsoft Entra ID, so the SID may be a directory account.",
            ),
            Verdict::OwnDomain => Some(
                "The SID belongs to this computer's own account domain (a deleted local account), so it is not ignored automatically.",
            ),
            Verdict::MachineDomainUnknown => Some(
                "Zword could not read this computer's account domain, so it cannot tell the SID from a local one.",
            ),
        }
    }

    /// The whole message: the folder, the SID and its account, the rights,
    /// and the ways forward with exact commands.
    pub fn message(&self) -> String {
        let path = &self.path;
        let sid = &self.sid;
        let user = &self.user_sid;
        let drive = path
            .get(..2)
            .filter(|prefix| prefix.ends_with(':'))
            .unwrap_or("C:");
        let risk = if self.confidential {
            "read, replace or swap"
        } else {
            "replace or swap"
        };
        let (holds, fix) = match self.mask {
            Some(mask) => (
                format!(
                    "its access list gives {}{} to {}",
                    describe_rights(mask),
                    if self.inherit_only {
                        ", for items created in it,"
                    } else {
                        ""
                    },
                    self.who()
                ),
                format!(
                    "  (a) {}, remove the entry{}:\n        {}",
                    match &self.account {
                        Account::Named(name) => format!("If {name} should not have these rights here"),
                        _ => "If the entry is stale (for example left by a profile migrated from another Windows installation)".to_owned(),
                    },
                    remove_entry_shell(&self.account),
                    remove_entry_command(path, sid, &self.account)
                ),
            ),
            None => (
                format!("it is owned by {}", self.who()),
                format!(
                    "  (a) If the owner is stale, take ownership (you may need an elevated prompt):\n        icacls \"{path}\" /setowner \"*{user}\""
                ),
            ),
        };
        let mut text = format!(
            "{REFUSAL_MARKER} \"{path}\": {holds}. Zword trusts only you, SYSTEM, Administrators and TrustedInstaller there, because any other principal with these rights could {risk} Zword's store or output files."
        );
        if let Some(reason) = self.why_not_ignored() {
            text.push(' ');
            text.push_str(reason);
        }
        text.push_str("\nWays forward:\n");
        text.push_str(&fix);
        text.push_str(&format!(
            "\n  (b) Or use a location that passes: create an owner-only folder and keep the store, and Zword's own state, in it:\n        mkdir \"{drive}\\zword-data\"\n        icacls \"{drive}\\zword-data\" /inheritance:r /grant:r \"*{user}:(OI)(CI)F\" \"*S-1-5-18:(OI)(CI)F\" \"*S-1-5-32-544:(OI)(CI)F\"\n      then pass --store \"{drive}\\zword-data\\store\" (zword, zword-mcp, zword-mcp setup) and set the environment variable ZWORD_STATE_DIR={drive}\\zword-data\\state (Zword's state is otherwise in %LOCALAPPDATA%\\zword, which is checked the same way). Give other output folders inside it too.\n  (c) Or, if you know what holds this SID and accept it, name it at start-up: zword-mcp {TRUST_FLAG} {sid}, or set {TRUST_ENV}={sid} for zword and zword-mcp. No MCP client can set this."
        ));
        text
    }
}

/// The one-line note for an orphaned entry that was ignored.
pub fn ignored_note(path: &str, sid: &str) -> String {
    format!(
        "\"{path}\": access list entry for {sid} ignored: no account on this computer has this SID, and this computer is in no domain or Entra tenant, so no logon can hold it. To remove the stale entry, in Windows PowerShell: {}",
        remove_entry_command(path, sid, &Account::NoneMapped)
    )
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn strict_values_and_the_notes_that_ask_for_no_access_list_change() {
        for off in ["", "0", "false", "No", " off "] {
            assert!(!strict_value(off), "{off:?}");
        }
        for on in ["1", "true", "yes", "strict", "2"] {
            assert!(strict_value(on), "{on:?}");
        }
        let note = parents_note(
            "D:\\",
            "S-1-5-11 (account NT AUTHORITY\\Authenticated Users)",
        );
        assert!(note.starts_with("\"D:\\\" can be changed by other accounts (S-1-5-11 "));
        assert!(note.contains(STRICT_FLAG) && note.contains(STRICT_ENV));
        let swapped = substituted_store("D:\\work\\.zword", "C:\\state\\store-roots\\ab");
        assert!(swapped.starts_with(REFUSAL_MARKER));
        assert!(swapped.contains("not the folder Zword recorded"));
        // Nothing an agent could take as an order to change permissions.
        for text in [note, swapped, unrecorded_store("D:\\s", "no key")] {
            for word in ["icacls", "/grant", "/remove", "SetAccessControl", "takeown"] {
                assert!(!text.contains(word), "{word} in {text}");
            }
            assert_eq!(text.lines().count(), 1);
        }
    }

    const ORPHAN: &str = "S-1-5-21-1000000001-1000000002-1000000003-1001";
    const MACHINE: [u32; 3] = [2000000001, 2000000002, 2000000003];

    fn sid(text: &str) -> Vec<u8> {
        parse_sid(text).unwrap()
    }

    #[test]
    fn sids_round_trip_and_bad_text_is_refused() {
        for text in [
            ORPHAN,
            "S-1-1-0",
            "S-1-5-32-544",
            "S-1-15-3-65536-599108337-2355189375-1353122160-3480128286-3345335107-485756383-4087318168-230526575",
            "S-1-281474976710655-4294967295",
        ] {
            assert_eq!(format_sid(&sid(text)).as_deref(), Some(text));
        }
        assert_eq!(sid("S-1-5-18"), [1, 1, 0, 0, 0, 0, 0, 5, 18, 0, 0, 0]);
        for bad in [
            "",
            "S-1",
            "S-1-5",
            "S-2-5-18",
            "S-1-5-x",
            "S-1-5--18",
            "S-1-5-4294967296",
            "S-1-281474976710656-1",
            "S-1-5-18 ",
            "Everyone",
            "S-1-5-1-2-3-4-5-6-7-8-9-10-11-12-13-14-15-16",
        ] {
            assert!(parse_sid(bad).is_err(), "{bad:?} parsed");
        }
        assert_eq!(format_sid(&[1, 2, 0, 0, 0, 0, 0, 5, 1, 0, 0, 0]), None);
        assert_eq!(format_sid(&[]), None);
        assert_eq!(
            domain_sid(&sid("S-1-5-21-2000000001-2000000002-2000000003")),
            Some(MACHINE)
        );
        assert_eq!(domain_sid(&sid(ORPHAN)), None);
    }

    #[test]
    fn only_an_orphaned_foreign_account_sid_on_a_standalone_computer_is_ignorable() {
        let orphan = sid(ORPHAN);
        let verdict = |sid: &[u8], account: &Account, join| {
            classify(sid, account, join, Some(MACHINE), Some(MACHINE))
        };
        assert_eq!(
            verdict(&orphan, &Account::NoneMapped, Join::Standalone),
            Verdict::Ignorable
        );
        // A live account, or a lookup that did not answer.
        assert_eq!(
            verdict(&orphan, &Account::Named("PC\\eve".into()), Join::Standalone),
            Verdict::Live
        );
        assert_eq!(
            verdict(&orphan, &Account::LookupFailed(1789), Join::Standalone),
            Verdict::LookupFailed
        );
        // A directory may hold the account.
        for (join, expected) in [
            (Join::Domain, Verdict::Directory),
            (Join::Entra, Verdict::Directory),
            (Join::Unknown, Verdict::JoinUnknown),
        ] {
            assert_eq!(verdict(&orphan, &Account::NoneMapped, join), expected);
        }
        // SIDs a token can hold without an account.
        for text in [
            "S-1-15-3-65536-599108337-2355189375-1353122160-3480128286-3345335107-485756383-4087318168-230526575",
            "S-1-15-2-1-2-3-4-5-6-7",
            "S-1-15-3-1",
            "S-1-5-5-0-123456",
            "S-1-5-80-1-2-3-4-5",
            "S-1-5-82-1-2-3-4-5",
            "S-1-5-83-1-2-3-4-5",
            "S-1-5-32-9999",
            "S-1-12-1-1-2-3-4",
            "S-1-11-96-1-2-3-4-5-6-7-8-9-10",
            "S-1-1-0",
            "S-1-5-21-0-0-0-497",
            "S-1-5-21-1-2-3",
            "S-1-5-21-1-2-3-4-5",
        ] {
            assert_eq!(
                verdict(&sid(text), &Account::NoneMapped, Join::Standalone),
                Verdict::NotAccountSid,
                "{text}"
            );
        }
        // This computer's own account domain, or the user's.
        let local = sid("S-1-5-21-2000000001-2000000002-2000000003-1999");
        assert_eq!(
            verdict(&local, &Account::NoneMapped, Join::Standalone),
            Verdict::OwnDomain
        );
        assert_eq!(
            classify(
                &orphan,
                &Account::NoneMapped,
                Join::Standalone,
                Some(MACHINE),
                Some([1000000001, 1000000002, 1000000003])
            ),
            Verdict::OwnDomain
        );
        assert_eq!(
            classify(&orphan, &Account::NoneMapped, Join::Standalone, None, None),
            Verdict::MachineDomainUnknown
        );
    }

    #[test]
    fn override_takes_exact_sids_and_refuses_broad_groups() {
        let parsed =
            parse_trusted_sids(&format!(" {ORPHAN}; *S-1-5-80-1-2-3-4-5,{ORPHAN}\n")).unwrap();
        assert_eq!(
            parsed
                .iter()
                .map(|sid| format_sid(sid).unwrap())
                .collect::<Vec<_>>(),
            [ORPHAN, "S-1-5-80-1-2-3-4-5"]
        );
        assert!(parse_trusted_sids("").unwrap().is_empty());
        for broad in [
            "S-1-1-0",
            "S-1-0-0",
            "S-1-3-0",
            "S-1-5-7",
            "S-1-5-11",
            "S-1-5-4",
            "S-1-5-32-545",
            "S-1-5-32-546",
            "S-1-5-21-1-2-3-513",
            "S-1-15-2-1",
            "S-1-16-4096",
        ] {
            let error = parse_trusted_sids(broad).unwrap_err().to_string();
            assert!(error.contains("broad built-in group"), "{broad}: {error}");
        }
        for bad in ["all", "*", "S-1-5-21-1-2-3-1001,off", "1", "true"] {
            assert!(parse_trusted_sids(bad).is_err(), "{bad:?} accepted");
        }
        assert_eq!(override_note(&[]), None);
        let note = override_note(&parsed).unwrap();
        assert!(note.contains(ORPHAN) && note.contains(TRUST_ENV), "{note}");
    }

    #[test]
    fn rights_are_named() {
        assert_eq!(
            describe_rights(0x001f_01ff),
            "full control (access mask 0x1f01ff)"
        );
        assert!(describe_rights(0x1000_0000).starts_with("full control"));
        assert!(describe_rights(0x0013_01bf).starts_with("modify"));
        assert_eq!(
            describe_rights(0x0001_0042),
            "delete, create files / write data, delete child items (access mask 0x10042)"
        );
        assert_eq!(describe_rights(0x0010_0000), "access mask 0x100000");
    }

    fn refusal() -> Refusal {
        Refusal {
            path: r"C:\Users\example".into(),
            sid: ORPHAN.into(),
            account: Account::NoneMapped,
            mask: Some(0x001f_01ff),
            inherit_only: false,
            confidential: false,
            verdict: Verdict::Directory,
            user_sid: "S-1-5-21-7-8-9-1001".into(),
        }
    }

    #[test]
    fn refusal_names_folder_sid_account_rights_and_every_way_forward() {
        let message = refusal().message();
        assert!(message.starts_with(REFUSAL_MARKER), "{message}");
        for needle in [
            r#""C:\Users\example""#,
            ORPHAN,
            "no account on this computer has this SID",
            "full control (access mask 0x1f01ff)",
            "joined to a domain",
            "in Windows PowerShell",
            &format!(
                r"$f = Get-Item -LiteralPath 'C:\Users\example'; $a = $f.GetAccessControl('Access'); $a.PurgeAccessRules([System.Security.Principal.SecurityIdentifier]'{ORPHAN}'); $f.SetAccessControl($a)"
            ),
            r#"mkdir "C:\zword-data""#,
            r#"icacls "C:\zword-data" /inheritance:r /grant:r "*S-1-5-21-7-8-9-1001:(OI)(CI)F" "*S-1-5-18:(OI)(CI)F" "*S-1-5-32-544:(OI)(CI)F""#,
            r#"--store "C:\zword-data\store""#,
            r"ZWORD_STATE_DIR=C:\zword-data\state",
            &format!("zword-mcp --trust-windows-sid {ORPHAN}"),
            &format!("ZWORD_TRUST_WINDOWS_SIDS={ORPHAN}"),
            "No MCP client can set this",
        ] {
            assert!(
                message.contains(needle),
                "missing {needle:?} in:\n{message}"
            );
        }

        let mut named = refusal();
        named.account = Account::Named(r"PC\CodexSandboxUsers".into());
        named.verdict = Verdict::Live;
        named.mask = Some(0x0013_01bf);
        named.path = r"D:\work\out".into();
        let message = named.message();
        assert!(
            message.contains(r"(account PC\CodexSandboxUsers)"),
            "{message}"
        );
        assert!(message.contains("modify"), "{message}");
        assert!(
            message.contains(&format!(r#"icacls "D:\work\out" /remove "*{ORPHAN}""#)),
            "{message}"
        );
        assert!(!message.contains("PowerShell"), "{message}");
        assert!(
            message.contains(r"If PC\CodexSandboxUsers should not have these rights here"),
            "{message}"
        );
        assert!(
            remove_entry_command(r"C:\it's", ORPHAN, &Account::NoneMapped)
                .contains(r"-LiteralPath 'C:\it''s'")
        );
        assert!(message.contains(r#"mkdir "D:\zword-data""#), "{message}");
        assert!(
            !message.contains("no account on this computer"),
            "{message}"
        );

        let mut failed = refusal();
        failed.account = Account::LookupFailed(1789);
        failed.verdict = Verdict::LookupFailed;
        assert!(failed.message().contains("Windows error 1789"));

        let mut owner = refusal();
        owner.mask = None;
        let message = owner.message();
        assert!(message.contains("it is owned by"), "{message}");
        assert!(
            message.contains(r#"icacls "C:\Users\example" /setowner "*S-1-5-21-7-8-9-1001""#),
            "{message}"
        );
    }

    #[test]
    fn ignored_note_is_one_line_with_folder_and_sid() {
        let note = ignored_note(r"C:\Users\example", ORPHAN);
        assert!(!note.contains('\n'));
        assert!(note.contains(r#""C:\Users\example""#) && note.contains(ORPHAN));
        assert!(note.contains("ignored: no account on this computer has this SID"));
    }
}
