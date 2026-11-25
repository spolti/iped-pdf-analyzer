# PDF Analyzer Plugin for IPED

A Java plugin for [IPED](https://github.com/iped-project/IPED) that performs deep structural analysis of PDF files using a pure-Java token scanner — no external tools required.

---

## How it works

The plugin reads each PDF's raw byte stream and counts the same structural tokens checked by 
[PDFiD](https://github.com/DidierStevens/DidierStevensSuite/blob/master/pdfid.py), Didier Stevens' Python triage tool 
for PDF files (part of the [DidierStevensSuite](https://github.com/DidierStevens/DidierStevensSuite) repository). 
`PdfIdExtractor` is an independent pure-Java reimplementation of that keyword-scanning approach:

| Token | Description |
|---|---|
| `obj` / `endobj` | Object count (mismatch = possible obfuscation) |
| `stream` / `endstream` | Stream count |
| `xref`, `trailer`, `startxref` | Cross-reference table |
| `/Page` | Page count |
| `/Encrypt` | Encryption flag |
| `/ObjStm` | Object streams |
| `/JS`, `/JavaScript` | Embedded JavaScript |
| `/AA`, `/OpenAction` | Auto-action triggers |
| `/AcroForm` | Interactive forms |
| `/JBIG2Decode` | JBIG2 filter (CVE-2009-0888 class) |
| `/RichMedia` | Rich media annotations |
| `/Launch` | OS command launch action |
| `/EmbeddedFile` | Embedded file payload |
| `/XFA` | XFA forms |
| `/URI` | URI actions |
| `/Colors > 2^24` | Colour space integer overflow |

All token counts are stored as `pdfid_*` extra attributes on the IPED item so analysts can filter and search by any individual counter.

Items that trip one or more indicators are tagged with:
- **category**: `Suspicious PDFs`
- **attribute**: `suspicious_pdf = true`
- **attribute**: `suspicious_reason = <semicolon-separated list of findings>`

---

## Project structure

This project uses a standard Maven structure for external IPED plugins:

```
pdf-analyzer-plugin/
├── pom.xml                                 ← Maven configuration
└── src
    ├── main/java/xyz/rebasing/iped/plugin/
    │   ├── SuspiciousPDFAnalyzerTask.java   ← IPED task entry point
    │   ├── Main.java                        ← Standalone CLI entry
    │   └── tools/
    │       ├── PDFMetadataExtractor.java    ← abstract extractor contract
    │       ├── PDFiDResult.java             ← token count model
    │       └── PdfIdExtractor.java          ← pure-Java byte scanner
    └── test/
        ├── java/xyz/rebasing/iped/plugin/tools/
        │   ├── PdfIdExtractorTest.java      ← 12 unit tests
        │   └── TestPdfBuilder.java          ← in-memory PDF builder
        └── resources/pdfs/
            └── clean.pdf                    ← benign reference PDF
```

**Key classes**:
- `SuspiciousPDFAnalyzerTask`: IPED task implementation that processes PDFs during evidence analysis
- `PdfIdExtractor`: Core engine performing token counting on PDF byte streams
- `Main`: Allows standalone scanning without IPED installation

---

## Prerequisites

- Java 8+
- Maven 3.6+
- IPED 4.3.1 installed

---

## Build

```bash
mvn clean package
```

The plugin JAR will be written to `target/iped-pdf-analyzer-plugin-1.0.0.jar`.

---

## Run the tests

```bash
mvn test
```

Expected output:

```
Tests run: 15, Failures: 0, Errors: 0, Skipped: 0
BUILD SUCCESS
```

---

## Standalone CLI

The JAR includes a `Main` class that you can run without IPED to scan PDFs manually.

### Scan a single file

```bash
 java -cp "target/iped-pdf-analyzer-plugin-1.0.0.jar:$HOME/.m2/repository/org/slf4j/slf4j-api/1.7.36/slf4j-api-1.7.36.jar" \
     xyz.rebasing.iped.plugin.Main --scan /path/to/suspect.pdf
```

### Scan an entire directory (recursive)

```bash
 java -cp "target/iped-pdf-analyzer-plugin-1.0.0.jar:$HOME/.m2/repository/org/slf4j/slf4j-api/1.7.36/slf4j-api-1.7.36.jar" \
     xyz.rebasing.iped.plugin.Main --scan ~/Downloads/PDFs/
```

### Sample output

```
────────────────────────────────────────────────────────────────────────
/home/user/Downloads/PDFs/suspect.pdf
  Status:                        SUSPICIOUS
  PDF Header:                    %PDF-1.3

  Structural
    obj                          6
    endobj                       6
    stream                       1
    endstream                    1
    ...

  JavaScript / Actions
    /JS                          1
    /JavaScript                  1
    /AA                          1
    /OpenAction                  0
    /Launch                      0

  Findings:
    • JavaScript detected (/JS=1, /JavaScript=1)
    • Auto-action detected (/AA=1, /OpenAction=0)

────────────────────────────────────────────────────────────────────────
Scanned: 1 file(s)  |  Suspicious: 1
```

Exit codes: `0` on success, `1` on bad arguments or missing path.

---

## Installation into IPED

### 1. Copy the JAR

```bash
cp target/iped-pdf-analyzer-plugin-1.0.0.jar <iped_root>/plugins/
```

### 2. Register the task

Open `<iped_root>/conf/TaskInstaller.xml` and add the task **directly after** `ParsingTask`:

```xml
<task class="iped.engine.task.ParsingTask"></task>
<task class="xyz.rebasing.iped.plugin.SuspiciousPDFAnalyzerTask"></task>
```

### 3. Register the category

Open `<iped_root>/conf/CategoriesConfig.json` and add `"Suspicious PDFs"` under `"Documents"` as a sibling category 
(without mimes, as it will be populated programmatically by the plugin):

```json
{"name": "Categories",
 "categories":[
   {"name": "Documents", "categories":[
     {"name": "RTF Documents", "mimes": ["application/rtf"]},
     {"name": "PDF Documents", "mimes": ["application/pdf"]},
     {"name": "Suspicious PDFs"},
     ...
   ]}
 ]}
```

**Important**: Use exactly `"Suspicious PDFs"` as the name, and do **not** add a `"mimes"` property. The plugin 
automatically assigns the `suspicious_pdf` attribute to flagged items, which causes IPED to categorize them under this category.

### 4. Declare custom metadata fields

Append the following lines to `<iped_root>/conf/metadataTypes.txt`.

**Why this is needed**: The plugin stores analysis results in custom fields (`suspicious_pdf`, `suspicious_reason`, and 
`pdfid_*` token counts). Without declaring them in `metadataTypes.txt`, IPED won't:
- Allow you to search or filter by these fields
- Properly index them for querying
- Display them correctly in the metadata panel
- Understand their data types (Boolean, String, Integer)

This step is **essential** for the plugin's data to be usable in IPED's interface.

**Metadata declarations**:

```
# PDF Analyzer plugin
suspicious_pdf             = java.lang.Boolean
suspicious_reason          = java.lang.String
pdfid_header               = java.lang.String
pdfid_obj                  = java.lang.Integer
pdfid_endobj               = java.lang.Integer
pdfid_stream               = java.lang.Integer
pdfid_endstream            = java.lang.Integer
pdfid_xref                 = java.lang.Integer
pdfid_trailer              = java.lang.Integer
pdfid_startxref            = java.lang.Integer
pdfid_page                 = java.lang.Integer
pdfid_encrypt              = java.lang.Integer
pdfid_objstm               = java.lang.Integer
pdfid_js                   = java.lang.Integer
pdfid_javascript           = java.lang.Integer
pdfid_aa                   = java.lang.Integer
pdfid_openaction           = java.lang.Integer
pdfid_acroform             = java.lang.Integer
pdfid_jbig2decode          = java.lang.Integer
pdfid_richmedia            = java.lang.Integer
pdfid_launch               = java.lang.Integer
pdfid_embeddedfile         = java.lang.Integer
pdfid_xfa                  = java.lang.Integer
pdfid_uri                  = java.lang.Integer
pdfid_colors_over          = java.lang.Integer
```

### 5. Run IPED (processing)

```bash
java -jar <iped_root>/iped.jar -d /path/to/evidence -o /path/to/output
```

During processing, IPED loads the plugin from the folder configured by `pluginFolder` in `<iped_root>/LocalConfig.txt` 
(default `../plugins/`). Flagged PDFs are categorized under **Suspicious PDFs** and the `pdfid_*` / `suspicious_*` attributes are written to the index.

### 6. Open the processed case (important — avoids `ClassNotFoundException`)

When you open the results with the generated SearchApp:

```bash
java -jar /path/to/output/iped/lib/iped-search-app.jar
```

IPED re-instantiates every task listed in the case's `TaskInstaller.xml` (via `Class.forName` on the app classloader) 
— **including this plugin**. It expects to find the plugin JAR in a `plugins` folder resolved as `<iped.app.root>/../plugins`,
meaning it should be placed along with <iped_root>, eg:
```
$ ls -lah
...
drwxr-xr-x. 1 blackbox blackbox 344 Oct 21 01:34 iped-4.3.1
drwxr-xr-x. 1 blackbox blackbox 174 Mar 28  2026 plugins
```

**The catch**: when launched from the output, `iped.app.root` is the case folder `output/iped`, so IPED looks for 
`output/plugins/` — a folder it never creates. The plugin JAR is therefore not on the classpath and you get:

```
java.lang.ClassNotFoundException: xyz.rebasing.iped.plugin.SuspiciousPDFAnalyzerTask
    at iped.engine.config.TaskInstallerConfig.getNewTaskInstances(...)
```

**Fix** — create the expected `plugins` folder as a sibling of the case `iped` folder, pointing at your real plugins 
folder. A symlink is recommended because it survives reprocessing (IPED only regenerates the `iped/` subfolder):

```bash
ln -sfn <iped_root>/../plugins /path/to/output/plugins
```

For example, if `<iped_root>` is `~/Downloads/iped/iped-4.3.1` and the output is `~/Downloads/iped/processamentoPdfs`:

```bash
ln -sfn ~/Downloads/iped/plugins ~/Downloads/iped/processamentoPdfs/plugins
```

Now open the SearchApp again — the plugin resolves correctly and the **Suspicious PDFs** category appears in 
the left-hand tree. The `suspicious_reason` field in the Metadata panel lists every triggered indicator per file.

---

## Suspicious indicators reference

| Indicator | Trigger condition |
|---|---|
| Missing/malformed PDF header | `%PDF-` not found in first 1 KB |
| Encrypted PDF | `/Encrypt` count > 0 |
| JavaScript | `/JS` or `/JavaScript` count > 0 |
| Auto-action | `/AA` or `/OpenAction` count > 0 |
| Launch action | `/Launch` count > 0 |
| Embedded file | `/EmbeddedFile` count > 0 |
| JBIG2Decode exploit filter | `/JBIG2Decode` count > 0 |
| RichMedia | `/RichMedia` count > 0 |
| Colour space overflow | `/Colors` followed by `>` with value > 16 777 216 |
| Mismatched obj/endobj | counts differ (obfuscation / corruption) |
| Mismatched stream/endstream | counts differ |
