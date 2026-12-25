# MartiniAD Lab — Full Walkthrough & Explanation

Target: `10.0.17.19` (DC01.DRY.MARTINI.BARS)

This document walks through every phase of the attack chain, explaining the
*why* behind each command — not just the syntax.

---

## Phase 1: Reconnaissance — `nmap -T4 -A`

```bash
nmap -T4 -A 10.0.17.19 -oN nmap.txt
```

- `-T4` = timing template (faster scan, less stealthy — fine for labs)
- `-A` = aggressive mode, bundles OS detection, version detection, script
  scanning, and traceroute into one flag
- `-oN` = save output in normal (readable) format

**What the output told us:** ports 88 (Kerberos), 389/636 (LDAP), 445 (SMB),
3268/3269 (Global Catalog) — this specific *combination* is the fingerprint
of a Domain Controller. A regular Windows machine wouldn't have Kerberos or
LDAP open. This single scan told us "this isn't just a server, it's the
brain of an Active Directory domain."

---

## Phase 2: Anonymous SMB Access

```bash
nxc smb 10.0.17.19 -u '' -p ''
```

**The concept:** SMB (Server Message Block) is Windows' file-sharing
protocol. Historically, Windows allowed "null sessions" — connecting with
blank username and password — for legitimate interoperability reasons
(older systems needed to query basic info without full auth). Many
environments never properly disable this.

When this returned `[+] DRY.MARTINI.BARS\:` with no error, it meant the
server accepted the blank credentials as a valid (anonymous) session — not
a real user, but enough to talk to SMB.

```bash
nxc smb 10.0.17.19 -u '' -p '' --shares
```

This asked the server, "what shares exist, and what can *this* anonymous
session do with each?" The `notes` share showing `READ,WRITE` for an
*anonymous* connection was the red flag — that's not default Windows
behavior at all; someone deliberately misconfigured it (intentionally, for
the lab).

---

## Phase 3: Pulling the Loot

```bash
smbclient //10.0.17.19/notes -N
```

`smbclient` opens an interactive FTP-like session to a specific share. `-N`
means "don't prompt for a password, use null/anonymous auth" — same concept
as the empty `-u '' -p ''` above, just a different tool.

Inside, `ls` lists files (just like a normal shell), and `get notes.txt`
downloads it to your local machine. `notes.txt` contained
`mprice:*martini*` — a username and password, left behind carelessly. This
represents a real-world finding: **credentials in plaintext files on
shares** is one of the most common initial-access findings in actual
pentests.

---

## Phase 4: Validating & Enumerating with `mprice`

```bash
nxc smb 10.0.17.19 -u 'mprice' -p '*martini*'
```

Just a login test — does this password actually work? `[+]` confirmed yes.

```bash
nxc smb 10.0.17.19 -u 'mprice' -p '*martini*' --users
```

**The concept:** Once authenticated (even as a low-privilege user),
SMB/RPC lets you query the domain's SAM (Security Account Manager)
database for a list of all user accounts. This is normal Windows
functionality for domain operations — any authenticated user can usually
see the user list, even if they can't do anything else with it. This is
how we discovered `ATHENA_SVC` and `athena.t0` existed at all.

```bash
nxc smb 10.0.17.19 -u 'mprice' -p '*martini*' --rid-brute
```

**The concept:** Every object in AD (users, groups, computers) has a
**SID** (Security Identifier) — a unique number. The last part of the SID
is called the **RID** (Relative Identifier), and RIDs are assigned
sequentially as objects are created (500, 501, 502...). "RID
brute-forcing" means systematically asking the server "what object has RID
500? 501? 502?" — even when normal username enumeration is restricted,
this lower-level trick can still reveal every object's name because the
RID→name lookup uses a different, often less-guarded mechanism
(`LsaLookupSids` via RPC).

---

## Phase 5: Kerberoasting

```bash
GetUserSPNs.py DRY.MARTINI.BARS/mprice:'*martini*' -dc-ip 10.0.17.19 -request
```

**The concept, explained slowly:**

In Kerberos, when you want to use a *service* (not log into a workstation,
but use something like a web app, database, etc.), you don't send your
password to that service directly. Instead:

1. You ask the Domain Controller for a **Ticket Granting Ticket (TGT)**
   using your own password
2. You then use that TGT to ask for a **Service Ticket (TGS)** for the
   specific service you want to use
3. Critically: that Service Ticket is **encrypted using a key derived from
   the service account's own password** — not yours

Here's the exploitable part: **any authenticated domain user is allowed to
request a Service Ticket for any service**, as long as that service has
registered an SPN (Service Principal Name) in AD. The Kerberos protocol
doesn't check "should this low-priv user be allowed to use this service"
at the ticket-*issuing* stage — it just hands out the ticket.

So when you ran `GetUserSPNs.py -request`, you were essentially saying:
"As `mprice`, give me a Service Ticket for `ATHENA_SVC`'s HTTP service."
The DC complied and handed back a ticket encrypted with `ATHENA_SVC`'s
password-derived key. You then take that encrypted blob **offline** and
try decrypting it with every password in a wordlist — if one works, you've
found `ATHENA_SVC`'s real password, entirely without triggering any
failed-login alerts, lockouts, or needing any special privilege.

```bash
hashcat -m 13100 athena.hash /usr/share/wordlists/rockyou.txt
```

- `-m 13100` tells hashcat exactly which hash format/algorithm this is
  (Kerberos 5 TGS-REP, etype 23) so it knows how to attempt decryption
- It then tries every password from rockyou.txt, computing what the
  resulting key *would* look like, and checking if it matches the stolen
  ticket's encryption

It found `1dirtymartini` — meaning that password, when used to derive the
decryption key, successfully "unlocked" the ticket data.

---

## Phase 6: Using the Cracked Password

```bash
nxc winrm 10.0.17.19 -u 'ATHENA_SVC' -p '1dirtymartini'
```

**WinRM concept (recap):** Windows Remote Management, Windows'
SSH-equivalent. Not every account can use it — only accounts in the
`Remote Management Users` group (or admins) are permitted. The `(Pwn3d!)`
result told us `ATHENA_SVC` *was* in that group, so we could get a real
shell.

```bash
evil-winrm -i 10.0.17.19 -u ATHENA_SVC -p '1dirtymartini'
```

This established that actual shell session.

---

## Phase 7: Checking Permissions (DACL reading)

```bash
nxc ldap ... -M daclread -o TARGET_DN='...' ACTION=read
```

**The concept:** Every object in Active Directory has a **DACL**
(Discretionary Access Control List) — essentially a list of "who is
allowed to do what" to that specific object. Reading this directly (rather
than relying on BloodHound's visualization) showed us exactly which SIDs
had rights like `GenericAll`, `WriteProperty`, or the specific
`DS-Replication-Get-Changes` permissions needed for DCSync. We checked
both the domain root object and `athena.t0`'s object specifically, and
confirmed `ATHENA_SVC` had none of the privileged rights needed — ruling
out an ACL-abuse path from that account.

---

## Phase 8: Password Reuse → Privilege Escalation

```bash
nxc smb 10.0.17.19 -u 'athena.t0' -p '1dirtymartini'
```

**The concept:** Since ACL abuse was a dead end, the next classic thing to
try is **credential reuse** — many environments (and many lab designers!)
reuse the same password across related accounts, especially ones that look
connected by naming (`ATHENA_SVC` / `athena.t0`). This worked, and
importantly, the `(Pwn3d!)` output told us `athena.t0` **is a local
administrator on the Domain Controller** — a massive escalation from a
Kerberoastable service account.

---

## Phase 9: DCSync — The Final Step

```bash
secretsdump.py DRY.MARTINI.BARS/athena.t0:'1dirtymartini'@10.0.17.19 -just-dc-user krbtgt
```

**The concept, this is the big one:** Domain Controllers constantly
replicate data between each other (if there's more than one DC) to stay in
sync — that's literally how multi-DC AD environments keep user/password
data consistent across sites. The protocol used for this is called
**DRSUAPI** (Directory Replication Service).

**DCSync abuses legitimate replication.** If an account has the specific
AD permissions `DS-Replication-Get-Changes` + `DS-Replication-Get-Changes-All`
(normally reserved for Domain Controllers themselves and Domain Admins),
that account can impersonate a Domain Controller and ask the real DC:
*"Sync me your data for this specific object."* The DC has no way to tell
the difference between a legitimate replication partner and an attacker's
tool making the same API calls — as far as the protocol is concerned, if
you have the rights, you're a DC.

Since `athena.t0` was a local admin (which implicitly grants/overlaps with
these replication rights on the DC), `secretsdump.py` could request the DC
"sync me the `krbtgt` account's data" — and got back its NTLM hash
directly, no password cracking needed at this stage, because DCSync
retrieves the actual stored hash from the database, not a derived ticket
like Kerberoasting did.

**Why krbtgt specifically matters (bonus context):** The `krbtgt` account
is what *signs* every single Kerberos ticket issued in the entire domain.
If you have its hash, you can forge your own tickets ("Golden Tickets")
that the domain will accept as legitimate — meaning total, persistent
control over authentication for the whole domain, even after passwords get
changed elsewhere.

---

## Final Answer

**KRBTGT NT Hash:** `22ebc290e67668629c8d0812662a9c51`

## Attack Chain Summary

1. Anonymous SMB null session → found `notes` share
2. `notes.txt` → leaked `mprice:*martini*`
3. RID brute-force enumeration → found `ATHENA_SVC`
4. Kerberoasted `ATHENA_SVC` → cracked `1dirtymartini`
5. Password reuse → same password worked for `athena.t0`
6. `athena.t0` was local admin on the DC → DCSync → KRBTGT hash → full
   domain compromise
