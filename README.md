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
| **D** | Monitoring agent stopped while its host still answers | T1562.001 | Checkmk history log | ✅ Tested 1 of 1 (second pass next) |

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

<img width="1377" height="873" alt="24 Turning on failed logins audits on dc and did the same with win target" src="https://github.com/user-attachments/assets/da9d7960-b6b4-4faa-ae82-f71d62856147" />

<img width="2527" height="1181" alt="25 used xfreerdp3 to send a failed signin attempt to windows target" src="https://github.com/user-attachments/assets/a0a4a76e-f64c-4356-b6d4-3d7f0f165546" />

### Building the detection

Each detection is a scheduled Graylog event definition, grouped by attacker IP, account and target host, so the alert says who, against whom, and where.

<img width="1898" height="903" alt="26 Event definition summery" src="https://github.com/user-attachments/assets/78e35989-e520-4f00-9636-f047b1190a45" />


### Running the attacks

Hydra against a local account, nxc against a domain account, and an nxc spray across seven names. The real password was the last entry on each list, so detection C gets a success to catch. (Passwords are blacked out; both accounts were rotated after the runs.)

<img width="1492" height="598" alt="27 ran a lil brute force test to see the logs in graylog" src="https://github.com/user-attachments/assets/aa6cb75d-d814-4185-b871-5c6f747d2537" />

<img width="1351" height="502" alt="28 Sent a brute force attack in call to my target pc using nxc" src="https://github.com/user-attachments/assets/e0f209d2-207e-4a38-9e0c-315e54a81795" />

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

<img width="2545" height="1136" alt="29 Brute force detected" src="https://github.com/user-attachments/assets/2e7808fc-0381-4051-a96f-c538000f10a2" />

<img width="2531" height="1018" alt="30 Brute force alerts in graylog" src="https://github.com/user-attachments/assets/e72d83fb-276a-471b-968a-92b637c42700" />

<img width="2550" height="1243" alt="31 Created a mini widget dashboard page" src="https://github.com/user-attachments/assets/5ae72cc8-85cc-4a96-9925-f0e243b41fa9" />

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

## D: monitoring agent stopped while its host still answers (T1562.001)

An attacker who turns off the monitoring agent blinds the defenders without taking the machine down. Checkmk's history log already goes into Graylog, so the question was how to tell "agent stopped" apart from "machine switched off" (my desktop is off almost every night).

### The signal

- **The answer is in a single log line.** When the agent is stopped but the machine is up, Checkmk's connection gets **refused**: the host's network stack answered. When the machine is off, the connection **times out**. The proof that the host is up sits on the same line, so no event correlation is needed (Graylog's correlation engine is a paid feature).
- **One query covers both kinds of host.** The house machines are host-checked on the agent port, so a stopped agent turns the *host* DOWN. The lab VMs are pinged, so a stopped agent turns the `Check_MK` *service* CRITICAL.

    _exists_:cmk_log AND cmk_state_type:"HARD" AND message:"Connection refused"
    AND ((cmk_type:"HOST ALERT" AND cmk_state:"DOWN")
      OR (cmk_type:"SERVICE ALERT" AND cmk_service:"Check_MK" AND cmk_state:"CRITICAL"))
    AND NOT cmk_host:"juicebox"

- Runs every 5 minutes over a 10-minute window, grouped by host, and fires on a single match. Priority High.

<img width="2541" height="1062" alt="34 created the T1562 001 Checkmk agent stopped  definition" src="https://github.com/user-attachments/assets/6176b1b0-77b5-4592-a14f-f95cfa989a23" />

### Backtest: the history changed under me

- **First backtest (three weeks, before building):** every "refused" line was a real agent-down moment (hosts added before their agent was installed, restarts during updates). None of ~18 nightly power-offs matched.
- **Second backtest, a week later, right before building:** two new matches, both my Windows desktop shutting down for the night. Since early December, Windows sometimes stops the agent service *before* the network goes down, so for a few seconds the port is refused instead of timing out. 2 of the last 5 shutdowns did this. "Refused means the machine is up" holds for my Linux hosts, not for a Windows host in the middle of shutting down.
- **Decision:** keep the desktop's logs and monitoring, but exclude it from D. Trade-off accepted: a real agent stop on the desktop isn't alerted (it still shows in the logs).
- **Final backtest (Nov 11 – Dec 20):** 8 lines, all explained: 4 from host onboarding and restarts, 4 from two planned reboots of the house server. Zero from the desktop.

<img width="2547" height="1002" alt="32 Making sure my exclusion for juicebox shutdowns don&#39;t create noise" src="https://github.com/user-attachments/assets/2c5afa72-66fd-4544-8616-303615ff1695" />

### Live tests

| Test | Expected | Result |
|-|-|-|
| Stop the agent on a lab VM (`iroh`) | `Check_MK` CRITICAL "Connection refused", then a D event | **D fired 5 min 22 s after the stop**, plus a second event 5 min later (overlapping windows, same as A/B/C). Agent restarted, back to OK |
| Restart the excluded desktop | host DOWN, no D event | Host went hard DOWN and back UP within a minute; **no D event** |

- The alert also showed up in my lab's live map within about a minute.
- **An honest note on the negative test:** this restart produced a *timeout*, not a refusal, so D wouldn't have matched even without the exclusion. The exclusion itself is proven by the backtest: with it, 0 desktop lines; without it, the two refused shutdowns.

<img width="621" height="207" alt="33 Shutting off the checkmk agent " src="https://github.com/user-attachments/assets/d04a0afc-2773-476f-bf5b-c2c8e8ed6054" />

<img width="2147" height="887" alt="35 Stopped the checkmk agent on iroh and checkmk caught it" src="https://github.com/user-attachments/assets/8cfb9b7a-963e-4371-874a-b861ae17973d" />

<img width="2541" height="637" alt="36 Agent down detection fired in graylog" src="https://github.com/user-attachments/assets/c72f30f7-776e-450f-9f76-fdd68d2233a2" />

<img width="1553" height="907" alt="37 alert shows up in Irohs Map " src="https://github.com/user-attachments/assets/ac33b1b0-d204-448e-8c38-68524cdab48d" />

<img width="2532" height="862" alt="38 Juicebox checkmk logs after restarting  " src="https://github.com/user-attachments/assets/89c836fb-9ae1-40df-9a93-00c0f2cdf1a2" />

<img width="2542" height="757" alt="39 exclusion works no alert " src="https://github.com/user-attachments/assets/39ab95d0-3778-484a-95d5-e002a7a13ee9" />

### What D doesn't cover

- A firewall dropping the agent port instead of stopping the agent looks like a power-off (timeout).
- An agent that's tampered with but still answering looks healthy.
- My Windows desktop (excluded, see above).
- Planned reboots of the house server fire D. That's expected on update days; there's no maintenance-window suppression.
- A host added to Checkmk before its agent is installed fires D.
- Time to alert can be up to ~10 minutes, set by the schedule.

---

## Roadmap

1. D: second live pass on a separate day.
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
- **Backtest again right before building.** D's first backtest was clean; a week later the same query matched two normal desktop shutdowns because Windows had changed its shutdown order.

## Stack

Graylog 7.2 (Open) · Graylog Sidecar + Winlogbeat · Filebeat · Checkmk 2.5 · Windows Server 2022 · Windows 11 · Kali Linux (Hydra, NetExec) · Hyper-V

---

More of my work: [BaSingSe-SOC](https://github.com/yossefhabib/BaSingSe-SOC) · [github.com/yossefhabib](https://github.com/yossefhabib) · [JuiceBot](https://github.com/yossefhabib/JuiceBot-AI)
