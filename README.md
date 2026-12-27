# SPACE-TMT

SPACE-TMT implements a reproducible algorithm that turns public security knowledge bases into threat modeling stencils and threat identification rules for satellites, unmanned aircraft and their ground systems.

[Method](SPACE-TMT/docs/METHODOLOGY.md) · [Editor](SPACE-TMT/README.md) · [User guide](SPACE-TMT/docs/USER_GUIDE.md) · [Examples](#examples) · [Library reference](SPACE-TMT/docs/reference/) · [Research data](SPACE-TMT/research/)

![SPACE-TMT showing a function diagram and its identified threats](SPACE-TMT/examples/2-502-ice/figures/inspector.png)

## Method

The input is a set of knowledge bases (KBs). The output is a set of stencils with their properties, and a set of threats with the conditions that identify them in a data flow diagram (DFD).

| Step | What the algorithm does | Result in this release |
|---|---|---|
| 1. Build the attack library | Classify every KB object as an asset, a TTP (tactic, technique or procedure), a vulnerability, a mitigation or a threat actor, and connect the objects. | 18,634 objects from 24 KBs and 123,641 relationships |
| 2. Derive the stencils | Assets with the same function, input and output share one stencil. Their differences become the properties of that stencil. | 210 stencils and 863 properties |
| 3. Derive the threats | Take each TTP whose definition confirms an action and a target. The action on the stencil of the target is the threat, and the preconditions of the TTP become DFD conditions. | 320 threats and 1,008 attack paths |

The algorithm fixes the order of the decisions and the record that each decision leaves. The classification criteria are inputs, so another team can apply its own criteria or KBs and run the same steps. [The methodology](SPACE-TMT/docs/METHODOLOGY.md) lists the algorithm line by line with the file that implements each line.

The editor is the implementation of the result. It evaluates a DFD against the rules and shows the TTPs, mitigations, vulnerabilities and threat actors behind each finding. Its workflow follows the [Microsoft Threat Modeling Tool (MS-TMT)](https://learn.microsoft.com/en-us/azure/security/develop/threat-modeling-tool).

## Run the editor

[Download the repository ZIP](https://github.com/Hanjan-inSANE/SPACE-TMT/archive/refs/heads/main.zip) and extract it, or clone the repository. The editor needs Python 3.10 or newer and a desktop browser.

**Windows** — double-click `SPACE-TMT/start.cmd`, or run the following commands from the repository root.

```powershell
cd SPACE-TMT
py -3 server.py
```

**macOS or Linux** — run the following commands from the repository root.

```sh
cd SPACE-TMT
python3 server.py
```

Open [http://127.0.0.1:8765/](http://127.0.0.1:8765/) and keep the terminal running. Choose **Open model**, load [system.space.json](SPACE-TMT/examples/2-502-ice/system.space.json), then choose **Identified threats → Entire model**. Press **Ctrl+C** in the terminal to stop the server.

## Examples

| Example | Diagrams | Subject |
|---|---|---|
| [Viasat KA-SAT](SPACE-TMT/examples/viasat-ka-sat/) | System and function | A satellite broadband network with its ground management systems, satellite and customer modem |
| [2/502 IR communications](SPACE-TMT/examples/2-502-ice/) | System and function | Push-to-talk communications between a brigade and a battalion |

## Guides

| Task | Guide |
|---|---|
| Draw a model and see how a control changes a finding | [Two-way file exchange](SPACE-TMT/docs/USER_GUIDE.md#draw-a-two-way-file-exchange) |
| Browse the stencils, property values, threats and attack paths | [Library reference](SPACE-TMT/docs/reference/) |
| Follow a decision from a KB object to a finding | [Evidence guide](SPACE-TMT/docs/EVIDENCE.md) |
| Reproduce the release or apply the algorithm to a changed KB | [Research workspace](SPACE-TMT/research/) |

## Repository layout

| Directory | Contents |
|---|---|
| [SPACE-TMT](SPACE-TMT/) | Editor, examples, tests, research data, algorithm implementation and documentation |
| [MS-TMT-Space-Template(legacy)](MS-TMT-Space-Template%28legacy%29/) | The earlier MS-TMT template, Viasat model and paper |

## License

The [MIT License](LICENSE) covers the project software. Source data, standards, publications and third-party figures keep the terms of their publishers. See the [source notes](SPACE-TMT/SOURCES.md) and the [source inventory](SPACE-TMT/research/M0_inputs/).
