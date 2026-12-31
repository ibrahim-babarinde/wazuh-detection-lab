# Wazuh Detection Lab

A purple-team lab built on Wazuh SIEM, where I manually simulated real MITRE ATT&CK techniques, measured what Wazuh's default ruleset actually catches, and wrote custom detection rules to close the gaps I found.

Companion project to [BruteGuard](https://github.com/ibrahim-babarinde/bruteguard) (a custom SSH brute-force detector). This project focuses on evaluating and extending an industry-standard SIEM instead of building a detector from scratch.

## Setup

- **Target/sensor:** Kali Linux VM (VirtualBox)
- **SIEM:** Wazuh 4.14 (all-in-one install — indexer, manager, dashboard on the same host)
- **Attack simulation:** Manually executed real attacker commands mapped to specific MITRE ATT&CK techniques (same techniques Atomic Red Team automates), then checked the Wazuh dashboard for detection

## Methodology

For each technique:
1. Run the real attacker command on the Kali host
2. Check the Wazuh dashboard (Threat Hunting → Events) for a matching alert
3. Record whether it was detected out of the box
4. For gaps, write a custom Wazuh rule and re-test to confirm detection

## Results

| # | Technique | MITRE ID | Detected by default? | Notes |
|---|---|---|---|---|
| 1 | Clear Linux auth log | T1070.002 |  No | Only a generic "sudo to root" event logged (level 3); no alert on the log file being wiped |
| 2 | Cron persistence | T1053.003 |  Yes | "Crontab entry changed" fires at level 5 out of the box |
| 3 | Sudoers backdoor (NOPASSWD rule) | T1548.003 |  No | Same as #1 — only generic sudo logging, nothing specific to the sudoers.d file change |
| 4 | SSH authorized_keys backdoor | T1098.004 |  No | No sudo involved at all, so there's no log trail; and the file isn't in Wazuh's default File Integrity Monitoring scope |

**2 of 4 techniques went completely undetected by Wazuh's default configuration.**

## Closing the gaps

### Gaps #1 and #3 — custom rules

Both of these left a sudo log line behind, so I wrote rules in `local_rules.xml` that match on the specific command context rather than just "sudo was used":

```xml
<group name="local,privilege_escalation,log_tampering,">

  <rule id="100002" level="12">
    <if_sid>5402</if_sid>
    <match>sudoers.d</match>
    <description>Possible privilege escalation: sudoers.d file modified via sudo</description>
    <mitre>
      <id>T1548.003</id>
    </mitre>
  </rule>

  <rule id="100003" level="12">
    <if_sid>5402</if_sid>
    <match>auth.log</match>
    <description>Possible log tampering: auth.log modified via sudo</description>
    <mitre>
      <id>T1070.002</id>
    </mitre>
  </rule>

</group>
```

Both rules build on rule `5402` ("Successful sudo to ROOT executed"), the generic event Wazuh already generates, and raise it to a high-severity, specifically-labeled alert only when the command touches a security-sensitive path.

### Gap #4 — File Integrity Monitoring, not a log rule

The SSH key backdoor didn't use `sudo`, so there was no log line to pattern-match against at all. The only way to catch it was real-time File Integrity Monitoring on the `.ssh` directory itself:

```xml
<directories realtime="yes">/home/kali/.ssh</directories>
```

This is a good illustration of why log-based detection and file-based detection are complementary, not interchangeable, some attacker actions simply don't generate a log line worth matching.

## Verification

After adding the custom rules and restarting `wazuh-manager`, I re-ran techniques #1 and #3 and confirmed both now fire correctly at severity level 12.

## Evidence

**Gap — before custom rules:**

![Default Wazuh only logs generic sudo usage for the auth.log clear](screenshots/01-gap-auth-log-sudo-only.png)

![Cron persistence is detected out of the box](screenshots/02-cron-persistence-detected.png)

![Default Wazuh only logs generic sudo usage for the sudoers backdoor](screenshots/03-gap-sudoers-backdoor-sudo-only.png)

**After the custom rules — both gaps now detected:**

![Custom rule fires for the sudoers backdoor](screenshots/04-fixed-sudoers-backdoor-detected.png)

![Custom rule fires for the auth.log tampering](screenshots/05-fixed-auth-log-tampering-detected.png)

## Lessons learned

- A SIEM's default ruleset is a starting point, not a finish line. Two of four basic techniques I tried went completely unnoticed out of the box.
- Generic "sudo was used" logging isn't the same as detecting what the sudo command actually did, context matters more than the fact that a privileged command ran.
- Some attacker behavior leaves no log trail at all. File Integrity Monitoring and log analysis need to work together to get real coverage.
- Mapping tests to MITRE ATT&CK IDs makes gaps and coverage legible to anyone else on a security team, not just understandable in isolation.

## Repo contents

- `local_rules.xml` — the custom Wazuh detection rules
- `screenshots/` — dashboard evidence for each test (before/after)
The SSH key backdoor didn't use `sudo`, so there was no log line to pattern-match against at all. The only way to catch it was real-time File Integrity Monitoring on the `.ssh` directory itself:

\`\`\`xml
<directories realtime="yes">/home/kali/.ssh</directories>
