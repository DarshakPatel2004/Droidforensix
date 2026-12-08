# Glossary

Domain terms for the DroidForensix dashboard. Plain-language labels are the user-facing names in Simple mode. Technical names are used in Advanced mode and in the code.

**App file**
An Android APK uploaded for analysis. Code and data term: *sample*.

**Analysis**
One full run of the analysis pipeline on one app file. Produces one result.

**Severity**
The backend's rating of an analysis, in four buckets: low, medium, high, critical. It is the source for the Risk level.

**Risk level**
The Simple-mode label for severity: No threats found (low), Suspicious (medium), Dangerous (high or critical). It is never called "Safe": the checks are static, and no evidence is not proof of benign.

**Known malware type**
The malware family the analysis attributes to an app file. Code term: *family*. Attribution is an estimate, not a confirmed identification.

**Suspicious servers and fingerprints**
Simple-mode label for indicators of compromise (IOCs): server addresses, IP addresses and file hashes found in an app file. Most are flags, not confirmed malicious infrastructure.

**Confidence level**
How sure the assessment is, shown next to the Risk level in Simple mode: High, Medium or Low. It starts from the assessment's own confidence figure and is lowered when the assessment was heuristic, flagged for manual review, or in conflict with a strong family match. High needs independent support from a strong family match. It is not a measured accuracy.

**Couldn't be checked**
The Simple-mode result for an app file the analysis never scored. It is never shown as Safe.

**Caveat line**
The one-sentence reminder that results are automated estimates, shown on every Simple-mode result.

**Simple mode**
The plain-language view for normies. Default for first-time visitors.

**Advanced mode**
The analyst view with the full technical detail: risk score, LLM summary, tabs for each analysis stage.

**Normie**
A non-technical user of Simple mode. Uploads an app file and reads the result.

**Analyst**
A technical user who works in Advanced mode.
