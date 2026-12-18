# Worked example · 2/502 IR push-to-talk communications

Start with the [system model](system.space.json) and follow a battalion phone call into the [function model](function.space.json). Both diagrams describe the same network. The second opens up every process in the first, including an optional operations log. You can check that the two views agree, then change one assumption and see which finding changes.

The starting point is the [U.S. Army account of the 2/502 IR exercise at JRTC 24-10, pages 1–2](https://www.lineofdeparture.army.mil/Portals/144/PDF/Journals/Army-Communicator/Spring%202025/2-502nd.pdf). Its illustration is titled *2/502nd IR ICE Data Flow*. This example covers the Instant Connect Enterprise (ICE) communications scenario. It makes no claim about the unit's current configuration, whether any incident occurred, or whether the optional logging service was deployed.

## Open the two views

1. From the [SPACE-TMT directory](../../), run `python server.py`. Open [the local editor](http://127.0.0.1:8765/) in your browser. Keep the server running while you work.
2. If you already have a diagram open, use **Download model** to keep a copy. Choose **Open model** and select `examples/2-502-ice/system.space.json` from your local checkout.
3. Select **2.0 BN ICE server** inside the **BN server** boundary. Choose **Check DFD**, then **Compare a refinement**. Select `function.space.json`. The expected message is “External interfaces match by role, direction, properties and required trust crossings.”
4. The comparison leaves the system diagram on the canvas. To inspect the functions, choose **Open model** again and load `function.space.json`. Find **2.1 Client audio I/O**, **2.2 PTT distribution**, **2.3 Network relay** and **2.4 Channel setup** inside the same boundary.
5. In **Inspector**, choose **Identified threats** and **Entire model**. With the bundled reference library, each diagram has **2 threat types and 12 matches**. Choose a finding to inspect the affected exchange. The [Inspector screenshot](figures/inspector.png) shows the working view.

**If the comparison button is missing**, select the numbered system process first. Clicking a boundary, a flow or one of the detailed functions does not select the parent. Use the JSON pair for the comparison. The [system TM7](ms-tmt/system.tm7) and [function TM7](ms-tmt/function.tm7) carry the drawings and properties for Microsoft Threat Modeling Tool interchange. The cross-file refinement references live in the SPACE JSON files. Run the SPACE detection rules in SPACE-TMT.

| Source illustration | System DFD | Function DFD |
|---|---|---|
| [![Original Army connectivity figure](figures/source.png)](figures/source.png) | [![System processes and trust domains](figures/system.png)](figures/system.png) | [![Refinement of all eleven processes](figures/function.png)](figures/function.png) |
| 13 endpoints, 12 connections | 11 processes, 61 directed flows | 28 functions, 81 directed flows |

Open any image at full size to read its labels. The figures are accompanying views. Use the saved models to inspect individual attributes.

## From the Army figure to the system DFD

BDE means brigade, BN means battalion and PTT means push-to-talk. The figure connects the BDE and BN servers. At each echelon, the server connects to three clients, a radio interface and Upper TI transport. The BDE server also connects to the Corps cloud. Counting each connection once gives **1 + 5 + 5 + 1 = 12**. The line colors alone do not establish direction. For example, the model uses **Talk** and **Listen** to distinguish the two directions of a voice session.

| Source endpoint | System instance | Detailed responsibilities | Stencil choice |
|---|---|---|---|
| BDE and BN ICE servers | 1.0 and 2.0 | .1 Client audio I/O, .2 PTT distribution, .3 Network relay, .4 Channel setup | Computing → Application execution, with the service role |
| Government phones | 3.0 and 7.0 | .1 Phone audio I/O, .2 Phone ICE client, .3 Audio setup | Computing → Operator interface and Application execution |
| ATAK devices | 4.0 and 8.0 | .1 ATAK audio I/O, .2 ATAK ICE client | Computing → Operator interface and Application execution |
| NIPR clients | 5.0 and 9.0 | .1 NIPR audio I/O, .2 NIPR ICE client | Computing → Operator interface and Application execution |
| Radio farm to TRIK and radio tied to TRIK | 6.0 and 10.0 | .1 Radio transmit, .2 Radio receive | Communications → Transmission and reception, with a different transceiver role in each direction |
| Two Upper TI transports and the XVIII ABN Corps cloud | BDE Upper TI, BN Upper TI and XVIII ABN Corps cloud | Remain external in both views | Service provider |
| Additional logging scenario | 11.0 BN Ops Log | 11.1 Record and transcribe, 11.2 Review console | Computing → Application execution and Operator interface |

The first ten processes and three external services account for the 13 pictured endpoints. The model adds a process for Ops Log and explicitly represents the people and remote radios exchanging information with these processes. Its **14 external entities** comprise six client users, two ICE administrators, two remote radio peers, three service providers and one log reviewer. The report discusses other communications capabilities separately. This pair assumes no connection between ICE, the K-1000 relay and MUOS.

### What was inferred

- **Client networks.** The report describes Wi-Fi dependence. The examples assign Wi-Fi to the government phone and ATAK voice exchanges at both echelons. The NIPR client medium remains unspecified. The association of each individual client with a medium is a modeling assumption.
- **Channel membership.** [ICE channel management](https://www.instantconnectnow.com/fedciv/federal-law-enforcement/) provides context for assigning users to channels. The example gives each server a separate roster, a setup function and a distribution function.
- **Audio profiles.** The [Phonak configuration guide, section 8.5](https://www.phonak-communications.com/en/wp-content/uploads/sites/31/2022/10/Configuration-for-radios-and-PTT-apps_v3_10.pdf#page=11) illustrates audio device selection. The example assumes each government phone saves the choice locally.
- **Operations log.** The vendor describes [recording, transcription and retrieval](https://www.instantconnectnow.com/military/automated-operations-logging/). This optional extension models one recording service and a reviewer. The physical database, retention interval, encryption settings and access policy remain unspecified.
- **Trust.** The perimeters express an analyst's assumptions about shared authority and local state. The original illustration provides connectivity. It does not document these security perimeters or establish privileges.

## Follow one call and its stored state

The following extract uses the labels from the function diagram. It shows a single direction and the optional recording branch. The full model also includes the return path and the other clients.

```mermaid
flowchart TD
    User["BN Phone user"] -->|Voice| Mic
    subgraph Phone["BN phone"]
      Mic["7.1 Phone audio I/O"] -->|Mic audio| Client["7.2 Phone ICE client"]
      Setup["7.3 Audio setup"] -->|Save| Profile[("BN phone audio profile")]
      Profile -->|Audio profile| Client
    end
    User -->|Audio choice| Setup
    Client -->|Talk| Input
    subgraph Server["BN server"]
      Input["2.1 Client audio I/O"] -->|Client speech| Distribution["2.2 PTT distribution"]
      Channel["2.4 Channel setup"] -->|New roster| Roster[("BN channel members")]
      Roster -->|Members| Distribution
      Distribution -->|Net feed| Relay["2.3 Network relay"]
    end
    Relay -->|Audio for logging| Recorder
    subgraph Log["BN Ops Log — optional"]
      Recorder["11.1 Record and transcribe"] -->|Voice file| Audio[("BN voice recordings")]
      Recorder -->|Transcript| Text[("BN channel transcripts")]
      Audio -->|Recording| Review["11.2 Review console"]
      Text -->|Log entries| Review
    end
    Reviewer["BN log reviewer"] -->|Review query| Review
    Review -->|Review results| Reviewer
```

The saved profile determines which local audio device the client uses. The channel roster determines who participates in the distribution. The optional recorder receives a copy of selected audio. A reviewer can retrieve the corresponding recording and transcript. These are distinct kinds of persistent state.

| System store | Function store and properties | Write or append | Read |
|---|---|---|---|
| BDE channel settings | BDE channel members · Configuration · `user_group` | 1.4 Channel setup | 1.2 PTT distribution |
| BN channel settings | BN channel members · Configuration · `user_group` | 2.4 Channel setup | 2.2 PTT distribution |
| BDE phone audio profile | Configuration · `application_configuration` | 3.3 Audio setup | 3.2 Phone ICE client |
| BN phone audio profile | Configuration · `application_configuration` | 7.3 Audio setup | 7.2 Phone ICE client |
| BN voice recordings | File and volume repository · `digital_audio` · `file` | 11.1 writes a file | 11.2 Review console |
| BN channel transcripts | File and volume repository · `digital_text` · `record` | 11.1 appends a record | 11.2 Review console |

Each system store uses **Generic store**. The function view specializes the same six stores. Each has one incoming **Store access** flow for a write or append and one outgoing **Store access** flow for a read. The read arrow follows the returned data from the store to the consuming process.

## Verify the refinement and trust boundaries

Collapsing each function into its parent must reproduce the system interfaces. In the JSON, `parentNodeId` connects each function to its system process. The corresponding stores, external entities and boundaries use `refParentNodeId`. Each inherited flow uses `refParentFlowId`. The verifier checks the direction, name, stencil, properties and boundary transitions. A name shared by two flows is insufficient to establish correspondence.

| Property | System view | Function view |
|---|---:|---:|
| Processes | 11 | 28 |
| Data stores | 6 | 6 |
| External entities | 14 | 14 |
| Generic Trust Boundary instances | 11 | 11 |
| Total directed flows | 61 | 81 |
| Flows crossing at least one perimeter | 49 | 49 |
| Flows internal to a domain | 12 | 32 |

All 61 original flows occur exactly once in the detailed view. The 20 additional flows connect functions within the same parent. For example, **Client speech** goes from 2.1 to 2.2. Both operate within the BN server, so the exchange creates no new external interface.

Each device, server and logging service has a local trust context. A client user sits outside the device's authority, and each server administers its own roster. The review role sits outside Ops Log. All boundaries use the same **Generic Trust Boundary** stencil.

| Domain | What the boundary encloses in the detailed view | Incoming / outgoing per instance |
|---|---|---:|
| BDE server | Four server functions and the BDE roster | 8 / 8 |
| BN server | Four server functions and the BN roster | 7 / 8 |
| BDE phone and BN phone | Audio I/O, ICE client, setup and local profile | 3 / 2 |
| BDE and BN ATAK, BDE and BN NIPR client | Audio interface and ICE client on each device | 2 / 2 |
| BDE radio and BN radio | Transmit and receive functions on each gateway | 2 / 2 |
| BN Ops Log | Recorder, review console, recordings and transcripts | 2 / 1 |

A single flow can cross two perimeters. **Audio for logging** exits the BN server and enters BN Ops Log. In both diagrams, 30 flows cross one boundary and 19 cross two, which gives 49 crossing flows and 68 transitions. The roster write and read both stay inside the BN server. The [Microsoft DFD walkthrough](https://learn.microsoft.com/en-us/azure/security/develop/threat-modeling-tool-getting-started) and [OWASP threat modeling guidance](https://cheatsheetseries.owasp.org/cheatsheets/Threat_Modeling_Cheat_Sheet.html) give background on representing changes of trust.

## Interpret and reproduce the findings

The table lists the matching branches for these particular flows in the [reference threat catalog](../../web/kb/threat_catalog.json). Other models can satisfy different branches.

| Finding | What to inspect | Basis in the catalog | Matches in each view |
|---|---|---|---:|
| Wi-Fi interference | **Talk** and **Listen** on the four assumed Wi-Fi connections. The matching branch uses `delivery=network`, `medium=RF` and `radio_network=wifi`. | CAPEC-604 and the D3FEND Wireless Command asset | 8 |
| Radio link interference | **Transmitted voice** and **Received voice** between the two modeled radio gateways and their remote peers. The branch uses `link_medium=wireless` and `medium=RF`. | CAPEC-601 and the D3FEND Wireless Link asset | 4 |

The [matcher](../../web/kb_match.mjs) keeps the Wi-Fi result when the same exchange also satisfies the broader radio rule. A pair of flows in opposite directions may share one physical medium. The 12 matches count modeled exposures on directed exchanges. They do not measure independent incidents, confirmed vulnerabilities or the number of pieces of equipment. Both views preserve the same affected interfaces, which explains the equal totals.

### Try one controlled change

1. Open `function.space.json`. Select **Voice file**, the flow from **11.1 Record and transcribe** to **BN voice recordings**. In **Details**, confirm that **Operation** is **write**. The saved diagram leaves **Authorization** unset.
2. Set **Authorization** to **not enforced**. Open **Identified threats → Entire model**. You should see **13 matches**, including one new **Unauthorized modification of file** finding. The catalog associates this scenario with ATT&CK T1565.001.
3. Select the same flow again and set **Authorization** to **enforced**. The additional finding disappears. Reopen the original JSON to restore the unknown value. Unknown and enforced have different meanings even though neither satisfies this condition.

The saved examples make no claim about the real deployment's authorization controls. The verifier tests all 17 relevant authorization or release-authorization properties independently on copies. Each explicit lack of enforcement adds one finding. Disabling all 17 yields 29 matches. Restoring enforcement returns the total to 12.

Two further checks isolate the impact of the modeling assumptions. Removing the Ops Log extension leaves 12 matches. Removing the assumed Wi-Fi medium information as well leaves four radio matches. This sensitivity test shows which conclusions depend on the inferred client media.

## Run the checks locally

From the directory containing `server.py`, use Python and Node.js as described in the [project README](../../README.md).

```sh
node examples/2-502-ice/verify.mjs
python -B tests/check.py
```

The [example verifier](verify.mjs) checks the twelve source connections, all eleven parent processes, the six store read/write pairs, the preserved interfaces, the per-domain crossing counts and the findings above. It also rejects deliberately altered copies, including a reversed flow, a duplicated reference and a store moved across a boundary. The editor tests exercise the library, matching engine and file export independently. The reported counts apply to the bundled reference release. Both views share one source and should be treated as a single modeling exercise.
