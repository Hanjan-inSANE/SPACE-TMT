# SPACE-TMT

SPACE-TMT is a threat modeling tool for satellites, unmanned aircraft and their ground systems. Draw a data flow diagram (DFD) of a system in the browser, and the editor lists the threats that match the diagram.

[User guide](SPACE-TMT/docs/USER_GUIDE.md) · [Examples](#examples) · [Library reference](SPACE-TMT/docs/reference/) · [Library and rules](SPACE-TMT/docs/LIBRARY.md) · [Research data](SPACE-TMT/research/)

![SPACE-TMT showing a function diagram and its identified threats](SPACE-TMT/examples/2-502-ice/figures/inspector.png)

## Features

| Feature | Description |
|---|---|
| Space-specific stencils | 210 stencils for spacecraft, unmanned aircraft, ground and communication functions, with 863 properties |
| Threat identification | 320 threats checked against the stencils, property values, data flows and trust boundaries of the diagram. The list updates with every change. |
| Sources of each threat | Attack techniques, mitigations, vulnerabilities and threat actors from 24 public knowledge bases (KBs), including SPARTA, MITRE ATT&CK and D3FEND |
| System and function diagrams | One diagram for the overall structure and one for the details, with a check that their interfaces agree |
| MS-TMT exchange | Models and a template for the [Microsoft Threat Modeling Tool (MS-TMT)](https://learn.microsoft.com/en-us/azure/security/develop/threat-modeling-tool) |
| Local use | Drawing, threat identification and export work offline |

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

Open [http://127.0.0.1:8765/](http://127.0.0.1:8765/) and keep the terminal running. Press **Ctrl+C** in the terminal to stop the server.

## Use the editor

1. **Draw the system.** Drag processes, data stores and external entities from **Library** onto the canvas. To connect two elements, choose a data flow and click its source and its target.
2. **Set the properties.** Select an element or a flow and enter the known values, such as platform, medium, operation and protections. Leave unknown values open.
3. **Add trust boundaries.** Place a boundary around the elements under the same control.
4. **Check the diagram.** **Check DFD** lists invalid flows and missing connections.
5. **Review the threats.** Open **Inspector → Identified threats**. Choose a threat to see the affected element, the attack techniques and the mitigations.
6. **Save the model.** **Download model** saves an editable file. **MS-TMT model** exports the diagram for MS-TMT.

Each identified threat has a status.

| Status | Meaning |
|---|---|
| **Unprotected** | The diagram meets the conditions of an attack, and every protection against it is set as absent. |
| **Check protection** | The diagram meets the conditions of an attack, and the diagram leaves the protection unknown. Confirm it in the real system. |

An attack path closes when one of its protections is set as in place. The [user guide](SPACE-TMT/docs/USER_GUIDE.md#draw-a-two-way-file-exchange) shows these steps with a small example.

## Examples

Choose **Open model** in the editor and load a `.space.json` file.

| Example | Files | Subject |
|---|---|---|
| [Viasat KA-SAT](SPACE-TMT/examples/viasat-ka-sat/) | [System](SPACE-TMT/examples/viasat-ka-sat/system.space.json), [function](SPACE-TMT/examples/viasat-ka-sat/function.space.json) | A satellite broadband network with its ground management systems, satellite and customer modem |
| [2/502 IR communications](SPACE-TMT/examples/2-502-ice/) | [System](SPACE-TMT/examples/2-502-ice/system.space.json), [function](SPACE-TMT/examples/2-502-ice/function.space.json) | Push-to-talk communications between a brigade and a battalion |

## Documentation

| Document | Contents |
|---|---|
| [User guide](SPACE-TMT/docs/USER_GUIDE.md) | Drawing, properties, findings, file exchange, CVE lookup and troubleshooting |
| [Library reference](SPACE-TMT/docs/reference/) | Every stencil, property, threat and identification condition |
| [Library and rules](SPACE-TMT/docs/LIBRARY.md) | Meaning and origin of the stencils and threats, and the evaluation of a diagram |
| [Evidence guide](SPACE-TMT/docs/EVIDENCE.md) | Worked traces from a KB object to a finding, and the test results |
| [Research workspace](SPACE-TMT/research/) | Source data, build scripts and the update procedure for a new KB version |

## Repository layout

| Directory | Contents |
|---|---|
| [SPACE-TMT](SPACE-TMT/) | Editor, examples, tests, documentation, source data and build scripts |
| [MS-TMT-Space-Template(legacy)](MS-TMT-Space-Template%28legacy%29/) | The earlier MS-TMT template, Viasat model and paper |

## License

The [MIT License](LICENSE) covers the project software. Source data, standards, publications and third-party figures keep the terms of their publishers. See the [source notes](SPACE-TMT/SOURCES.md) and the [source inventory](SPACE-TMT/research/M0_inputs/).
