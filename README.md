# BaSingSe Detections

Detections I build and test in my home SOC lab: attack my own machines, predict what the attack should leave behind, write the detection, prove it fires, and write down what it misses.

The lab itself (firewall, Graylog SIEM, Checkmk monitoring, a local AI assistant, the attack VMs) is documented in **[BaSingSe-SOC](https://github.com/yossefhabib/BaSingSe-SOC)**. This repo is only the detection work.

*Status: December 2026. My detailed notes are in a private repo. This page is the summary.*

---

## Detections

| | Detection | ATT&CK | Data | Status |
|-|-|-|-|-|
| **A** | Brute force: repeated failed logons for one account | T1110.001 | Windows Security log | ✅ Tested 2 of 2 |
| **B** | Password spray: one source failing against many accounts | T1110.003 | Windows Security log | ✅ Tested 2 of 2 |
| **C** | Follow-up: network or RDP logon to the target from a source not on the allowlist | T1110 | Windows Security log | ✅ Tested |
| **D** | Monitoring agent stopped while its host still answers | T1562.001 | Checkmk history log | 🟡 Designed and backtested; live test next |

All detections are scheduled **Graylog Open 7.2** event definitions (Filter & Aggregation). No paid features.

**How I work on each one:**
1. Write down what the attack should leave in the logs, before running it.
2. Run the attack and check each prediction. A wrong prediction is a finding.
3. Baseline normal activity, then pick thresholds from it.
4. Build the alert, read the config back, and test it on at least two separate days.
5. Write down what it can't see.

---

## T1110: password guessing against RDP (A, B, C)

Kali brute-forces and sprays RDP on a Windows 11 target in an isolated Hyper-V lab with its own domain controller. Graylog has to say who attacked, which account, which machine, and whether the attacker got in.

| | Detection | Logic |
|-|-|-|
| **A** | Brute force (T1110.001) | 10 or more failed logons for one account from one source in 10 minutes |
| **B** | Password spray (T1110.003) | One source failing against 5 or more different accounts in 20 minutes |
| **C** | Follow-up | A successful network or RDP logon to the target from any source not on a baseline allowlist |

### Getting the evidence first

- **Default Windows audit policy hid half the evidence.** Out of the box, neither the DC nor the target logged failed NTLM or Kerberos checks. I turned failure auditing on, on both.
- **The first failed logon from Kali** confirmed my first two predictions: logon type 3 (not 10), and the source IP and workstation name present on the event.

[PHOTO 24 — Turning on failed logins audits on dc and did the same with win target]

[PHOTO 25 — used xfreerdp3 to send a failed signin attempt to windows target]

### Building the detection

Each detection is a scheduled Graylog event definition, grouped by attacker IP, account and target host, so the alert says who, against whom, and where.

[PHOTO 26 — Event definition summery]

### Running the attacks

Hydra against a local account, nxc against a domain account, and an nxc spray across seven names. The real password was the last entry on each list, so detection C gets a success to catch. (Passwords are blacked out; both accounts were rotated after the runs.)

[PHOTO 27 — ran a lil brute force test to see the logs in graylog]

[PHOTO 28 — Sent a brute force attack in call to my target pc using nxc]

### Results

Every test ran on two separate days (two passes).

| Test | Expected | Result |
|-|-|-|
| Brute force, local account (Hydra) | A, then C on the success | **A 2 of 2**, **C 1 of 1** |
| Brute force, domain account (nxc) | A, then C on the success | **2 of 2** |
| Password spray, 7 names (nxc) | B | **B 2 of 2** |
| B during the brute-force runs | silent | silent |
| Baseline, normal activity | all silent | highest failed-logon group was 3, well under 10 |
| Account lockout | none (lab has no lockout policy) | none |

- **Time to alert:** A from 46 s to about 4.5 minutes, B from about 2.5 to 9 minutes, C within one 5-minute cycle. The spread comes from where the attack lands in each alert's schedule.
- **119 failed logons** across both passes, all from Kali. The dashboard counts matched my run log exactly.
- **88% "wrong password", 12% "no such user"**, which is what you'd expect from a focused attack plus a spray of made-up names.
- **Threshold edges** (9 failures stays silent, 10 fires) are confirmed from the alert configuration. My test runs for those overlapped, so I don't count them as tested.

[PHOTO 29 — Brute force detected]

[PHOTO 30 — Brute force alerts in graylog]

[PHOTO 31 — Created a mini widget dashboard page]

### What I found along the way

- **Failed RDP logons are logon type 3, not type 10.** With Network Level Authentication the password is checked before a desktop session exists. Rules that filter on type 10 miss these attacks.
- **Log shipping lag decides how an alert must be scheduled.** Events arrived ~1–15 s late on a warm VM and ~70 s late right after boot. Each alert searches a window twice as long as its interval, so nothing falls between checks. The cost is that each attack raises two events.
- **Windows writes the username exactly as the attacker typed it.** `JDOE` and `jdoe` count as different accounts, which splits a brute-force count. The fix is to lower-case usernames in the pipeline (not built yet).
- **Tools leave their own noise.** nxc added a failed logon as `user` on every run, so I count attempts from the logs, not the wordlist.
- **4625 on the target beats 4776 on the DC as the main signal.** 4625 carries the source IP. For these attempts the DC's 4776 had an empty workstation field.

### What these detections don't cover

- Slow guessing that stays under the threshold.
- One account attacked from many changing sources.
- **Password guessing over Kerberos**, which writes events on the DC and no failed logon on the target. This is the biggest gap.
- Any machine that isn't shipping logs. Nothing alerts yet when a source goes quiet.

---

## Next: D, monitoring agent stopped while its host still answers (T1562.001)

An attacker who turns off the monitoring agent blinds the defenders without taking the machine down. Checkmk's history log already goes into Graylog, so the question was how to tell "agent stopped" apart from "machine switched off" (my desktop is off every night).

- **The answer is in a single log line.** When the agent is stopped but the machine is up, Checkmk's connection gets **refused**: the host's network stack answered. When the machine is off, the connection **times out**. So the proof that the host is up sits on the same line, and no event correlation is needed (Graylog's correlation engine is a paid feature).
- **Backtested on three weeks of history before building anything.** Every "refused" match was a real agent-down moment (hosts added before their agent was installed, agent restarts during updates). None of the ~18 nightly power-offs matched.
- **Already known blind spots:** a firewall dropping the agent port instead of stopping the agent looks like a power-off; an agent that's tampered with but still answering looks healthy.

Live test (stopping an agent on a lab VM) is next.

---

## Roadmap

1. D: live test, then results here.
2. Kerberos password guessing on the domain controller (the biggest T1110 gap).
3. Alert when a log source stops sending.
4. Publish the detections as Sigma rules (after real rule IDs and `sigma check`).
5. Lower-case usernames in the pipeline.

## Lessons learned

- **Predict the evidence before running the test.** A wrong prediction is a finding. With no prediction, it's just a demo.
- **Baseline before choosing a threshold.** The allowlist and thresholds came from what normal days looked like.
- **Read the config back before saving it.** Two look-alike field names would have made an alert that never fires.
- **Silence only counts after the alert has run over the attack.** An empty alerts page five seconds after an attack proves nothing.
- **Test every query against real data, not only a mock.** Graylog matches keyword fields on the whole value: `ALERT` finds nothing where the field says `SERVICE ALERT`. A query that passed my fake data returned nothing in production.

## Stack

Graylog 7.2 (Open) · Graylog Sidecar + Winlogbeat · Filebeat · Checkmk 2.5 · Windows Server 2022 · Windows 11 · Kali Linux (Hydra, NetExec) · Hyper-V

---

More of my work: [BaSingSe-SOC](https://github.com/yossefhabib/BaSingSe-SOC) · [github.com/yossefhabib](https://github.com/yossefhabib) · [JuiceBot](https://github.com/yossefhabib/JuiceBot-AI)
