# 2/502 IR communications

This example models push-to-talk communications between a brigade and a battalion at system level and at function level.

[System model](system.space.json) · [Function model](function.space.json) · [User guide](../../docs/USER_GUIDE.md) · [Library and rules](../../docs/LIBRARY.md)

The source is the [U.S. Army account of the 2/502 IR exercise at JRTC 24-10, pages 1–2](https://www.lineofdeparture.army.mil/Portals/144/PDF/Journals/Army-Communicator/Spring%202025/2-502nd.pdf) with its figure *2/502nd IR ICE Data Flow*. ICE is the Instant Connect Enterprise communications software. The example adds an illustrative operations log, and [the assumptions](#modeling-assumptions) list every other addition.

| Source figure | System diagram | Function diagram |
|---|---|---|
| [![Original Army connectivity figure](figures/source.png)](figures/source.png) | [![System processes and trust domains](figures/system.png)](figures/system.png) | [![Refinement of all eleven processes](figures/function.png)](figures/function.png) |
| 13 endpoints, 12 connections | 11 processes, 61 flows | 28 functions, 81 flows |

## Open the example

1. In the [SPACE-TMT directory](../../), run `python server.py` and open [the editor](http://127.0.0.1:8765/).
2. Choose **Open model** and select `system.space.json`.
3. Select **2.0 BN ICE server**, choose **Check DFD → Compare a refinement** and select `function.space.json`. The expected message is “External interfaces match by role, direction, properties and required trust crossings.”
4. Choose **Open model** and load `function.space.json`. The boundary **BN server** holds **2.1 Client audio I/O**, **2.2 PTT distribution**, **2.3 Network relay** and **2.4 Channel setup**.
5. Choose **Identified threats → Entire model**. The system diagram has **24 threats and 341 matches**, and the function diagram **31 threats and 502 matches**.

The [system TM7](ms-tmt/system.tm7) and [function TM7](ms-tmt/function.tm7) carry the drawings and properties for the Microsoft Threat Modeling Tool. The JSON files also hold the refinement links.

## System diagram

BDE means brigade, BN means battalion and PTT means push-to-talk. The figure connects the BDE and BN servers. Each server connects to three clients, a radio interface and Upper TI transport, and the BDE server also connects to the Corps cloud. This gives **1 + 5 + 5 + 1 = 12** connections.

| Source endpoint | System | Functions | Stencil |
|---|---|---|---|
| BDE and BN ICE servers | 1.0, 2.0 | .1 Client audio I/O, .2 PTT distribution, .3 Network relay, .4 Channel setup | Computing → Application execution |
| Government phones | 3.0, 7.0 | .1 Phone audio I/O, .2 Phone ICE client, .3 Audio setup | Computing → Operator interface, Application execution |
| ATAK devices | 4.0, 8.0 | .1 ATAK audio I/O, .2 ATAK ICE client | Computing → Operator interface, Application execution |
| NIPR clients | 5.0, 9.0 | .1 NIPR audio I/O, .2 NIPR ICE client | Computing → Operator interface, Application execution |
| Radio farm to TRIK, radio tied to TRIK | 6.0, 10.0 | .1 Radio transmit, .2 Radio receive | Communications → Transmission and reception |
| Two Upper TI transports, XVIII ABN Corps cloud | External | External | Service provider |
| Added operations log | 11.0 BN Ops Log | 11.1 Record and transcribe, 11.2 Review console | Computing → Application execution, Operator interface |

The **14 external entities** are six client users, two ICE administrators, two remote radio peers, three service providers and one log reviewer.

### Modeling assumptions

| Subject | Basis | Assumption |
|---|---|---|
| Client networks | The report describes Wi-Fi dependence. | The phone and ATAK voice flows use Wi-Fi. The medium of the NIPR clients stays open. |
| Channel membership | [ICE channel management](https://www.instantconnectnow.com/fedciv/federal-law-enforcement/) assigns users to channels. | Each server has its own roster, a setup function and a distribution function. |
| Audio profiles | The [Phonak configuration guide, section 8.5](https://www.phonak-communications.com/en/wp-content/uploads/sites/31/2022/10/Configuration-for-radios-and-PTT-apps_v3_10.pdf#page=11) shows the choice of an audio device. | Each government phone saves the choice locally. |
| Operations log | The vendor describes [recording, transcription and retrieval](https://www.instantconnectnow.com/military/automated-operations-logging/). | One recording service and one reviewer. Encryption, retention and access policy stay open. |
| Trust | The figure shows connectivity. | Each device, server and logging service is one trust domain. |
| Direction | The figure draws undirected lines. | **Talk** and **Listen** are separate flows of a voice session. |

## Function diagram

The following extract shows one direction of a battalion phone call and the recording branch.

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

The saved profile selects the audio device of the client, and the roster selects the participants of the distribution. The recorder receives a copy of the selected audio, and the reviewer retrieves the recording and the transcript.

| System store | Function store and properties | Write or append | Read |
|---|---|---|---|
| BDE channel settings | BDE channel members · Configuration · `user_group` | 1.4 Channel setup | 1.2 PTT distribution |
| BN channel settings | BN channel members · Configuration · `user_group` | 2.4 Channel setup | 2.2 PTT distribution |
| BDE phone audio profile | Configuration · `application_configuration` | 3.3 Audio setup | 3.2 Phone ICE client |
| BN phone audio profile | Configuration · `application_configuration` | 7.3 Audio setup | 7.2 Phone ICE client |
| BN voice recordings | File and volume repository · `digital_audio` · `file` | 11.1 writes a file | 11.2 Review console |
| BN channel transcripts | File and volume repository · `digital_text` · `record` | 11.1 appends a record | 11.2 Review console |

The system diagram uses **Generic store** for the six stores, and the function diagram uses their specific kinds. The read arrow follows the data from the store to the process.

### Refinement

Collapsing each function into its system reproduces the interfaces of the system diagram.

| Count | System diagram | Function diagram |
|---|---:|---:|
| Processes | 11 | 28 |
| Data stores | 6 | 6 |
| External entities | 14 | 14 |
| Trust boundaries | 11 | 11 |
| Flows | 61 | 81 |
| Flows that cross a boundary | 49 | 49 |
| Flows inside one domain | 12 | 32 |

All 61 system flows occur once in the function diagram. The 20 added flows connect functions of the same system, such as **Client speech** from 2.1 to 2.2.

### Trust boundaries

| Domain | Contents in the function diagram | Incoming / outgoing flows |
|---|---|---:|
| BDE server | Four server functions and the BDE roster | 8 / 8 |
| BN server | Four server functions and the BN roster | 7 / 8 |
| BDE phone, BN phone | Audio I/O, ICE client, setup and local profile | 3 / 2 |
| BDE and BN ATAK, BDE and BN NIPR client | Audio interface and ICE client | 2 / 2 |
| BDE radio, BN radio | Transmit and receive functions | 2 / 2 |
| BN Ops Log | Recorder, review console, recordings and transcripts | 2 / 1 |

In both diagrams, 30 flows cross one boundary and 19 cross two. **Audio for logging** exits the BN server and enters BN Ops Log.

## Identified threats

A match is one threat on one element or flow. The function diagram has more matches because a function also takes the threats of its system for the flows that enter from outside, and a software function takes the attacks that arrive in its input.

| Family | System matches | Function matches |
|---|---:|---:|
| Loss of integrity | 66 | 103 |
| Information disclosure | 77 | 114 |
| Loss of availability | 41 | 63 |
| Deception and impersonation | 80 | 112 |
| Authentication and authorization failures | 77 | 110 |
| **Total** | **341** | **502** |

The source states no protection, so every match is marked **Check protection**. *Interruption of data exchange* on the four links to the remote radio peers lists radio jamming (CAPEC-601). The eight Wi-Fi flows also list Wi-Fi jamming (CAPEC-604).

### Change one control

1. Open `function.space.json` and select **Voice file**, the flow from **11.1 Record and transcribe** to **BN voice recordings**.
2. Set **Authorization** to **not enforced**. The total stays at 502, and five matches change to **Unprotected**. Three cover changing, forging and deleting the recordings. Two cover attacks on **11.1 Record and transcribe** that use a path or a command in its input to write the recordings.
3. Set **Authorization** to **enforced**. The three matches of the recordings disappear, which leaves 499, and **11.1 Record and transcribe** returns to **Check protection**. Open the original file to restore the open value.

Without the operations log, the system diagram has 311 matches of 24 threats and the function diagram 467 of 26.

## Verify the example

Run the following commands in the directory that contains `server.py`.

```sh
node examples/2-502-ice/verify.mjs
python -B tests/check.py
```

The [verifier](verify.mjs) checks the twelve source connections, the eleven systems, the six store pairs, the kept interfaces, the boundary crossings and the findings. It also rejects altered copies, such as a reversed flow or a store moved across a boundary.
