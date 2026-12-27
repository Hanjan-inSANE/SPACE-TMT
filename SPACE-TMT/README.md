# SPACE-TMT editor

The SPACE-TMT editor draws data flow diagrams (DFDs) of satellite and unmanned aircraft systems, identifies the threats that match a diagram and traces each finding to its knowledge base (KB) records.

[User guide](docs/USER_GUIDE.md) · [Library and rules](docs/LIBRARY.md) · [Evidence guide](docs/EVIDENCE.md) · [Library reference](docs/reference/) · [Examples](examples/) · [Evaluation](evaluation/) · [Research workspace](research/)

## Start the editor

Use Python 3.10 or newer. Open a terminal in this directory, which contains `server.py`, `web/` and `resources/`. Use `python3` on macOS or Linux and `py -3` on Windows if `python` starts another version.

```sh
python --version
python server.py
```

On Windows, [start.cmd](start.cmd) locates Python 3 and starts the server. Open [127.0.0.1:8765](http://127.0.0.1:8765/) in a desktop browser. If another application uses the port, run `python server.py --port 8766` and open [127.0.0.1:8766](http://127.0.0.1:8766/). Press **Ctrl+C** to stop.

Drawing, evaluation and export work offline. **Retrieve CVEs** sends a product search to the National Vulnerability Database (NVD) on request.

## Inspect a complete diagram

1. Save any work on the canvas with **Download model**. Choose **Open model** and select [system.space.json](examples/2-502-ice/system.space.json).
2. Choose **Identified threats → Entire model**. The release reports 335 matches of 21 threats. All are marked **Check protection**, because the model leaves its controls open. One threat can match several elements.
3. Select **2.0 BN ICE server**, choose **Check DFD → Compare a refinement**, then select [function.space.json](examples/2-502-ice/function.space.json). The comparison checks the external interfaces and trust transitions.
4. Load the function diagram with **Open model**. The [walkthrough](examples/2-502-ice/) maps the system processes to functions, lists the assumptions and shows how a control changes the results.

[![System diagram of the worked example](examples/2-502-ice/figures/system.png)](examples/2-502-ice/figures/system.png)

## Make a first finding

1. Drag **File and volume repository** from **Data Store** and **Computing** from **Process**. Set **Representation** on the repository to **file**.
2. Choose **Store access** from **Data Flow**, click the repository and then the process. Set **Operation** to **read** and **Authorization** to **not enforced**.
3. Open **Identified threats**. **Information disclosure from file and volume repository** is marked **Unprotected**.
4. Set **Authorization** to **enforced**. The finding disappears.

The [full exercise](docs/USER_GUIDE.md#draw-a-two-way-file-exchange) adds the return flow and explains an unset value.

## Model files

| File | Purpose | Use |
|---|---|---|
| `.space.json` | Native editable model | Working copy, including the references between a system diagram and its function diagram |
| `.tm7` | MS-TMT model | Exchange of a drawing with an embedded template. The [example files](examples/2-502-ice/ms-tmt/) test an installation. |
| [SPACE_CURRENT.tb7](web/SPACE_CURRENT.tb7) | MS-TMT template | Stencils and list properties for MS-TMT, in a flat hierarchy |

SPACE-TMT evaluates the rules in [kb_match.mjs](web/kb_match.mjs). Keep a JSON copy before exchanging drawings.

## Inspect the library

| Question | Source |
|---|---|
| Which functions belong to a system? | [Stencil hierarchy](docs/reference/README.md#stencils) |
| Which KB object supports a property? | [Evidence guide](docs/EVIDENCE.md) and [stencil catalog](web/kb/catalog.json) |
| Which conditions identify a threat? | [Threat reference](docs/reference/README.md#threats) and [threat catalog](web/kb/threat_catalog.json) |
| How did an object reach the library? | **Library → KB objects** in the editor and [object map](web/kb/object_map.json) |

## Verify the installation

Use Python and Node.js 20 or newer. Run the commands from this directory.

```sh
python -B tests/check.py
node examples/2-502-ice/verify.mjs
python -B research/reference.py --check
```

The first command checks the catalogs, the MS-TMT template, the export endpoint, the rule engine, the source references and the editor events. The second checks the two example diagrams, their shared interfaces and the effect of controls. The third compares the library reference with the catalogs. The [troubleshooting section](docs/USER_GUIDE.md#troubleshooting) covers start and import problems.

This product uses data from the NVD API but is not endorsed or certified by the NVD.
