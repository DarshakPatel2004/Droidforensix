# Low-rated samples with a strong family match

The pipeline rated these low severity, but a deterministic family signature matched. An analyst should review each one.

| sha256 | family | family method | family conf | verdict method | risk score |
|---|---|---|---|---|---|
| `21c91c4cb01c7fd286dc8fa6122f6c43a5227677ffbe3566aa37204cd9e494fe` | NGate | signature_v3 | 0.9 | llm | 30 |
| `3c81526bcb801d7dcfaea7f379528471d745a36e3c1bdc41877b4bed34b5dce6` | NGate | signature_v3 | 0.9 | llm | 30 |
| `562c92478e7cf5790e6bd8d706c51d9178ea1bd58537575f03edbbb427f54fc9` | DroidKungFu | signature_v3 | 1.0 | llm | 35 |
| `65ac82b8d756a548760f16e1c8671197716f5b7b1bdfb72f1adce34e0aec4824` | BaseBridge | signature_v3 | 1.0 | llm | 40 |
| `752f3cacdad6753d4c02bb8e40ef3e0990b55466c18a7b80ec6fa7b9706e40ab` | NGate | signature_v3 | 0.9 | llm | 30 |
| `75b06872276a85812c28398d125938fc420fa84774576ea8221592db612cb1b2` | Plankton | signature_v3 | 0.87 | llm | 30 |

## First-pass triage (not a verdict)

Written from the pipeline's recorded evidence (`family.json` signals and the step 7 narrative). Nothing was decompiled or re-checked against the APK. An analyst has to confirm each point.

| Sample(s) | Family signal that matched | Why it may be real | Why it may be a false match | Priority |
|---|---|---|---|---|
| `21c91c4c…`, `3c81526b…`, `752f3cac…` (3 samples, same evidence) | NGate: C2 `nfck.loseyourip.com`, class boost `iq`, 1459 classes | A specific, non-ad C2 host. Three samples share it. The verdict is low (30) with "no dangerous permissions declared", which looks like a static miss. | Only two signals matched, and a class-name boost can fire on common code. | **High**: confirm the C2 host appears in the code, and check for the NGate tell-tale classes. |
| `65ac82b8…` | BaseBridge: string `androidterm`, native API match, C2 `wap.soso.com`, permissions (READ_SMS, READ_PHONE_STATE) | SMS and phone-state reads plus native code fit BaseBridge. Six signals matched. | `wap.soso.com` may be a shared host. | **High**: check the SMS-read code paths and the native library. |
| `562c9247…` | DroidKungFu: string `runcmd`, native API match, C2 `adwo.com`, two permissions | `runcmd` and native code are more specific than the domain. | `adwo.com` is an ad network, so the domain alone is weak. | Medium: check the `runcmd` use and whether the native library is the source. |
| `75b06872…` | Plankton: string `airpush`, C2 `api.airpush.com`, ad permissions | Plankton is an adware family. | `airpush` is an ad SDK that many benign apps embed, so this is the most likely false match. | Low: check whether it is just the ad SDK. |

Suggested order: the NGate group first (one check covers three samples), then BaseBridge, DroidKungFu and Plankton.
