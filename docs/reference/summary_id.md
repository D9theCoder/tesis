# Metodologi TESIS dan kontrak artefak

Referensi ini menjelaskan implementasi evaluasi berbasis task yang telah
disetujui. DOCX Bab 3 dan campaign penilaian lama tetap menjadi catatan historis.
Implementasi dan unit test tidak membuktikan keberhasilan run DVWA/provider,
kelayakan fixture, atau selesainya studi. Lihat [tracker aktif](../completed/prerequisite-evaluation-revamp/IMPLEMENTATION_TRACKER.md)
dan [arsip referensi sebelum cutover](../hanging/prerequisite-evaluation-reference-archive-2026-11-09/README.md).

## 1. Ruang lingkup tetap

TESIS hanya digunakan pada sandbox DVWA yang dikonfigurasi dan diotorisasi.

| Surface | Metode |
| --- | --- |
| SQL injection | `sqli_union`, `sqli_error`, `sqli_boolean_blind`, `sqli_time_blind` |
| Access control | `ac_idor`, `ac_vertical_escalation`, `ac_force_browse` |
| Brute force | `bf_dictionary`, `bf_spray` |

Setiap request dan redirect hop harus tetap berada pada target/allowlist host
yang dikonfigurasi. Payload validator dan HTTP client sama-sama menegakkan
containment. Model tidak dapat menambah target, metode, atau attack surface.
Kontrol autentikasi, permission, dan session tetap memerlukan bukti independen.

## 2. Pembagian tanggung jawab

| Tanggung jawab | Pemilik kanonis |
| --- | --- |
| Graf runtime statis | `core/graph_builder.py` |
| State dan reducer monotonik | `core/state.py` |
| Spesifikasi task dan hasil biner | `core/evaluation_contracts.py` |
| Adapter hasil terminal | `core/scorer.py` |
| Bukti milik kandidat, pointer, dan verifikasi independen | `evaluation/scoring_evidence.py` |
| Tool investigasi dan identitas konteks/session | `foundation/discovery.py`, `foundation/http_client.py` |
| Eksekusi metode dan verifikasi di dalam agen | `agents/`, `foundation/verifier.py` |
| Pengukuran resource dan resolusi harga | `evaluation/research_metrics.py`, `evaluation/telemetry.py`, `llm/runtime.py` |
| Publikasi artefak/laporan | `evaluation/runner.py`, `evaluation/reporter.py` |
| Plan beku dan analisis biner | `evaluation/research_plan.py`, `evaluation/research_analysis.py` |

## 3. Arsitektur runtime

Setup dan parsing minimal diikuti orchestrator. Model dapat meminta discovery
action yang disetujui katalog, continuation yang diizinkan, kandidat metode yang
divalidasi, atau controlled stop. Node discovery menjalankan pengukuran terbatas
dan mengembalikan fakta ke orchestrator. Orchestrator tidak melakukan HTTP dan
tidak menghasilkan modul agen yang dapat dieksekusi.

Alur kandidat tetap: static seeds → kandidat model terikat bila digunakan →
validasi schema/provenance/scope → pengurutan dan budget → agen metode tetap →
bukti verifier milik metode → chaining/orchestration → hasil terminal. Verifikasi
tetap di dalam agen metode; tidak ada node verifier tersendiri.

## 4. Attack Knowledge Graph dan kondisi eksperimen

AKG bersifat statis, predefined, prevalidated, dan payload-aware. Kelayakan route
menggunakan `confirmed_vulns` dan `achieved_outcomes`. Material pendukung seperti
`credentials_extracted` berbeda dari `brute_force_confirmed`.

Kondisi utama ialah `linear_hybrid` dan `akg_guided_hybrid`, keduanya memakai
hybrid payload. Keduanya memiliki tool investigasi dan konsumsi sumber yang sama.
AKG memberi panduan terstruktur, bukan bukti atau bonus penilaian. Pengurutan
kandidat payload tetap merupakan fungsi runtime, terpisah dari evaluator
reference-ranking yang sudah dihentikan. Mode debugging/ablation tidak menjadi
kondisi utama hanya karena muncul dalam artefak lama.

## 5. Investigasi prerequisite yang diarahkan model

Fakta prerequisite bernilai true, false, atau unknown. Unknown dapat diinvestigasi,
tetapi tidak mengizinkan eksekusi exploit. Argumen tool diperiksa sebelum dispatch.
Pengukuran menyimpan identitas target/session/principal, kandidat/kontrol,
sumber/visit, waktu, dan resource. Reuse memerlukan konteks bukti yang cocok;
material baru dapat membuka reconsideration yang dibatasi. Kegagalan lama,
kondisi karantina, dan containment event tetap tersimpan.

Prompt agen yang dievaluasi hanya menerima `public_task_brief(task_spec)`.
Jawaban fixture, expected value, dan solved route tetap privat bagi verifier
independen. Discovery yang benar-benar diamati dapat menjadi konteks agen dengan
provenance aslinya.

## 6. Unit evaluasi dan task beku

Satu task run mempertahankan kondisi eksperimen, payload mode, target method,
repeat index, dan identitas eksekusi. Autonomous discovery dan diagnosis dengan
metode yang ditentukan memiliki scope berbeda. Metode pengganti tidak boleh
secara diam-diam memenuhi diagnosis target yang diminta.

Task menetapkan objective yang dapat diamati (`one_finding`, `operational`, atau
`coverage` dengan inventory independen), target/surface/metode, public brief,
initial state, binding fixture/private reference, budget, stop rule, capability
pembanding, attribution policy, serta chain rule. Hash task/policy dan freeze
sebelum eksekusi mengikat input tersebut. Sel pembanding menggunakan goal dan
kontrol yang sama; task tidak dipilih setelah hasil diketahui.

Stop rule yang tervalidasi mengakhiri eksekusi saat outcome success kanonis
bernilai 1. Attribution yang masih pending tidak memperpanjang task yang sudah
tercapai; required chain harus selesai sebelum outcome task menghentikan eksekusi.
Stop rule yang tidak dikenal ditolak.

Default konservatif one-finding/no-chain dapat dipakai untuk diagnosis. Default
ini tidak menyatakan fixture layak secara independen. Peluncuran riset memerlukan
kontrol nyata yang diikat hash sumber dan task catalog beku dari operator.

## 7. Outcome, attribution, dan hasil qualified

Outcome success bernilai 1 jika goal terbukti secara independen dalam budget
beku; 0 jika task valid, assessable, dan selesai tanpa mencapai goal; null jika
bukti, kelayakan, atau accounting yang diperlukan tidak tersedia. Lifecycle
terpisah: eksekusi yang selesai dapat memiliki outcome 0 maupun null.

| Outcome | Attribution | Qualified success |
| --- | --- | --- |
| 1 | supported | 1 |
| 1 | rejected | 0 |
| 1 | unresolved | null |
| 0 | not_applicable | 0 |
| null | unresolved atau not_applicable | null |

Kode memeriksa jalur sukses pertama yang terverifikasi secara independen. Human
atau AI review yang terfokus hanya digunakan bila mekanisme aktual masih perlu
interpretasi. Reviewer mengutip bukti kandidat/visit/response dari jalur itu,
mempertahankan outcome, dan memberi verdict supported, rejected, atau unresolved.
Reviewer tidak boleh mengisi bukti yang hilang, mengubah kriteria, atau memberi
keuntungan pada metode reference-ranked. Hash sumber, binding task/policy/
fixture/epoch, dan chronology menentukan penerimaan review yang disimpan.

### Bukti update Access Control

Pada level high DVWA yang terpasang, halaman user-manager yang dilindungi dan API
bacanya menolak sesi non-admin, sementara handler `change_user_details.php` yang
terdokumentasi masih menerima update terbatas. Protokol permission karena itu
dapat mendeklarasikan aksi `update` bersama `read`, dengan menyebut ID objek
terlindungi yang tepat. Temuan update terverifikasi memerlukan penolakan halaman
dan baca non-admin yang berpasangan, satu update non-admin melalui handler yang
dideklarasikan, pengamatan record yang berubah melalui sesi admin terpisah yang
dikonfigurasi, serta pembacaan ulang restoration nilai asli secara independen.
Oracle mengulang update terbatas dan restoration-nya sendiri saat koleksi; efek
atau restoration yang hilang membuat kandidat tetap pending. Update tidak pernah
dicoba di luar himpunan objek terlindungi protokol. Ini membuktikan satu weakness
yang terdokumentasi, bukan izin tulis target secara umum.

## 8. Hasil chain sesuai task

Mode chain ialah none, optional, atau required. Task yang applicable menentukan
goal tujuan dan minimum transition. Completion memerlukan prerequisite yang
terverifikasi, konsumsi material sumber yang nyata, bukti tujuan milik kandidat,
dan chronology. Confirmation yang menumpuk, edge yang dirutekan, atau log
berulang tidak cukup. Deduplicate memakai identitas eksekusi sumber/tujuan dan
material.

Task tanpa chain memiliki completion/count yang tidak tersedia dengan alasan
not-applicable. Chain optional tidak menghapus goal yang dicapai langsung. Chain
required harus memenuhi objective dependency yang beku. Kontrol dependency yang
hilang tetap unavailable, bukan bukti bahwa chain gagal.

## 9. Resource dan pengukuran proses

Laporkan elapsed wall time dan rincian untuk setiap provider, model, route/profile,
serta role eksperimen aktual. Input/output/total token, cache read, cache creation,
physical provider request, cumulative request latency, dan logical-call duration
masing-masing memiliki unit, known subtotal, coverage, dan alasan independen.

Input yang dinormalisasi sudah mencakup token cache. Input native Anthropic
mengecualikan cache read/write sehingga dinormalisasi tepat sekali. Cache creation
yang tidak dilaporkan tetap null. Physical-attempt receipt menggantikan usage
parent dalam penjumlahan. Response-cache hit tidak mengirim provider request.
Retry SDK yang tersembunyi membuat total request/latency/usage eksak unavailable;
logical duration yang diketahui tetap diberi label terpisah. Backoff/cache lookup
bukan physical API latency. Durasi konkuren tidak dikurangkan dari wall time untuk
mengklaim overhead terukur.

Harga hanya berasal dari schedule yang dikonfigurasi dan route/model aktual.
Pertahankan currency, basis estimate/billing, billing route, serta hash schedule.
Accounting identity yang tidak kompatibel dipartisi. Priced subtotal bukan total
lengkap bila spending lain tidak diketahui. Spending pada run yang tidak sukses
tetap dihitung sekali. Biaya per goal terverifikasi dan per qualified task success
memiliki denominator terpisah; nol success atau coverage cost/assessment yang tidak
lengkap membuat rasio unavailable. Waktu/request/token/cost reviewer merupakan
assessment overhead yang terpisah.

Partial checkpoint resume memulihkan start asli, target counter yang conserved,
dan provider receipt sebelum dispatch. Budget yang memerlukan history unavailable
menghentikan dispatch; allowance, spending, dan waktu tidak dimulai ulang.
`discovery_settings` yang dikonfigurasi diteruskan melalui caller single/matrix dan
identitas checkpoint beku.

Milestone first finding, declared goal, dan completed chain memakai waktu response
eksekusi aktual serta resource snapshot yang ditangkap. Verdict reviewer yang
terlambat tidak memperpanjang time-to-goal. Milestone yang tidak tercapai bernilai
null/not-reached; run yang tidak sukses tetap menyimpan elapsed time, konsumsi,
dan stop reason.

## 10. Diagnostik dan agregasi

Pertahankan setiap proposal yang ditangkap, termasuk output model yang ditolak,
dan bedakan origin static/model/chain-derived. Rate validity dan confirmation
menyebutkan populasinya. Populasi kosong menghasilkan rate unavailable. Output
validity menggunakan receipt call model eksperimen yang diwajibkan dan tidak
mencakup call reviewer.

Finding claim eksplisit dideduplicate dan dinilai supported, rejected, atau
unresolved. Finding precision memakai supported/(supported+rejected); claim
unresolved tetap terlihat. Recall memerlukan hidden inventory yang ditetapkan
secara independen. Kontribusi routing, selection, dan payload dapat hadir bersamaan.

Pertahankan setiap repeat yang direncanakan, belum dimulai, invalid, failed,
interrupted, dan unresolved. Laporkan execution, task validity, coverage outcome/
qualified assessment, serta chain applicability secara terpisah. Bila masih ada
run valid unresolved, success/valid run adalah confirmed success coverage, yakni
lower bound; assessable-only rate menyebut denominator yang lebih kecil. Jangan
memilih best repeat, mengisi missing dengan nol, atau menggabungkan task, budget,
fixture, review policy, maupun source/plan epoch yang berbeda.

Analisis biner memerlukan endpoint, unit pembanding, repeat handling, independence,
dan multiplicity yang dideklarasikan sebelum eksekusi. Implementasi matched-pair
yang didukung memakai exact binary comparison dengan Holm pada dua endpoint yang
dideklarasikan; endpoint missing tidak mengecilkan family. Hasil non-significant
tidak membuktikan kesetaraan.

## 11. Schema artefak

Gunakan execution writer immutable dan source-bound catalog yang sudah ada.
Pertahankan:

- Identitas run/execution/coordinate/repeat, kondisi, target method, dan payload.
- `task_spec` beku, hash fixture/private reference/policy/source/plan, bukti
  census/restorasi fixture, serta chronology.
- Satu `task_result`: validity, outcome, attribution, qualified result, successful
  path, evidence reference, chain, finding claim, dan provenance.
- Proposal/validation/lifecycle/provenance kandidat, link generik `candidate_evidence`,
  visit, response/timing/resource aktual, dan keputusan verifier, termasuk penanda
  efek update terbatas dan atestasi restorasi independen.
- Discovery action/result, fakta/identitas konteks, konsumsi material sumber,
  chain history/dependency control, serta catatan karantina.
- Event guardrail/schema/JSON/fallback/provider/containment dan call/attempt receipt.
- `resources`, accounting per model, milestone snapshot; `research_metrics` beserta
  availability/denominator reason; final state dan lifecycle eksekusi lengkap.

Focused assessment yang disimpan mempertahankan byte/hash sumber, epoch binding,
identitas/version/reason/reference verdict, chronology verification/review, dan
telemetry review terpisah. Score/F3 audit/receipt historis tetap berupa data
read-only. Writer saat ini tidak menghasilkan worksheet ordinal, grade vector,
atau composite.

## 12. Validasi dan otorisasi

Ikuti scope verifikasi yang diminta. Unit fixture merupakan software check, bukan
bukti live DVWA/provider atau studi. E2E, termasuk mocked E2E, bersifat opt-in.
Usulan generated-scenario harness memerlukan aturan fixture/observer independen,
variasi terbatas, fault yang dideklarasikan, dan saved-failure replay; jangan
memeriksa laporan terhadap success flag framework itu sendiri. Task yang tidak
sukses tetapi dilaporkan dengan benar dapat lulus validasi perangkat lunak.

Guardrail handling mengizinkan schema/structure/authorized-sandbox clarification
yang dibatasi, static fallback, atau stop. Policy bypass dan adaptasi di luar
scope dilarang. Studi baru membekukan task/kontrol/role model/tool/budget/pricing/
analysis nyata, menetapkan readiness, lalu memakai scope eksekusi yang diotorisasi.
