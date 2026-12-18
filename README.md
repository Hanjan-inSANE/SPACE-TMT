# SPACE-TMT

Model a satellite, an unmanned aircraft, or a supporting ground system as a data flow diagram. Inspect the threats that match the diagram and follow each finding back to its source records.

**SPACE-TMT is an independent research tool that imitates the [Microsoft Threat Modeling Tool (MS-TMT)](https://learn.microsoft.com/en-us/azure/security/develop/threat-modeling-tool).** It runs locally and uses its own stencil library and threat identification rules. It is not a Microsoft product.

[Get started](SPACE-TMT/README.md) · [User guide](SPACE-TMT/docs/USER_GUIDE.md) · [Worked example](SPACE-TMT/examples/2-502-ice/) · [Library reference](SPACE-TMT/docs/reference/) · [Research data](SPACE-TMT/research/)

![SPACE-TMT showing a system diagram and the Inspector](SPACE-TMT/examples/2-502-ice/figures/inspector.png)

## Run the editor

[Download the repository ZIP](https://github.com/Hanjan-inSANE/SPACE-TMT/archive/refs/heads/main.zip) and extract it, or clone the repository. Enter the **inner** `SPACE-TMT` directory containing `server.py`. The editor needs Python 3.10 or newer and a desktop browser. There are no Python packages to install for the editor.

**Windows** — double-click `SPACE-TMT/start.cmd` in the extracted repository, or run the following commands from the repository root.

```powershell
cd SPACE-TMT
py -3 server.py
```

**macOS or Linux** — from the repository root, run the following.

```sh
cd SPACE-TMT
python3 server.py
```

Open [http://127.0.0.1:8765/](http://127.0.0.1:8765/) manually. Keep the terminal running. Use **Open model** to load [system.space.json](SPACE-TMT/examples/2-502-ice/system.space.json). Choose **Identified threats → Entire model** to see the findings. Save edits with **Download model**. Press **Ctrl+C** in the terminal to stop the server.

## Choose a starting point

| I want to… | Start here |
|---|---|
| Draw a model and see a finding appear and disappear | [Two-way file exchange](SPACE-TMT/docs/USER_GUIDE.md#draw-a-two-way-file-exchange) |
| Compare a system model with its functions | [2/502 IR communications example](SPACE-TMT/examples/2-502-ice/) |
| Browse the 210 stencils, property values, 185 threat types and 850 branches | [English library reference](SPACE-TMT/docs/reference/) |
| Understand what counts as evidence | [Methodology](SPACE-TMT/docs/METHODOLOGY.md) and [worked evidence traces](SPACE-TMT/docs/EVIDENCE.md) |
| Reproduce or update the release from 24 KBs | [Data, scripts, audits and build commands](SPACE-TMT/research/) |
| Use the original Microsoft template and VIASAT model | [MS-TMT-Space-Template(legacy)](MS-TMT-Space-Template%28legacy%29/) |

## Repository layout

- [SPACE-TMT](SPACE-TMT/) contains the application, examples, tests, research records and English documentation. The editable model format is `.space.json`. The editor also exports `.tm7` drawings and includes a [Microsoft-compatible stencil template](SPACE-TMT/web/SPACE_CURRENT.tb7). SPACE-TMT evaluates its own detection rules.
- [MS-TMT-Space-Template(legacy)](MS-TMT-Space-Template%28legacy%29/) preserves the original template, model, paper, README, license and images as they appeared in [the previous repository tree](https://github.com/Hanjan-inSANE/SPACE-TMT/tree/c678dbfc34b14b46a0ca706a576df2fa0da6f36a).

The repository's [MIT license](LICENSE) covers the project software. Upstream data, standards references, publications and third-party figures retain their respective terms. See [source notes](SPACE-TMT/SOURCES.md) and the [source inventory](SPACE-TMT/research/M0_inputs/).
