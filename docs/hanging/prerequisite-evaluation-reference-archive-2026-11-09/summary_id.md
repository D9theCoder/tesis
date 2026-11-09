# Ringkasan Teknis Tesis

**Arah revisi yang disepakati (belum diimplementasikan):** LLM memilih
penggunaan tool probing yang sudah tersedia. Evaluasi memakai verifikasi tujuan
dan atribusi; hasil chain dan penggunaan sumber daya dilaporkan terpisah.
Reference ranking, `Srun` berbobot, serta checker F3 dan penilaian lima komponen
akan dihapus dari alur prospektif. Lihat [desain evaluasi](evaluation-design.md) dan
[handoff penghapusan](../active/prerequisite-evaluation-revamp/HANDOFF_OBSOLETE_EVALUATION_REMOVAL_2026-11-09.md). Materi implementasi dan historis di bawah
ini tetap mengikuti kontrak asalnya sampai migrasi dilaksanakan.

Dokumen ini menetapkan desain penelitian dan kontrak runtime yang tetap.
Ground truth metodologi adalah
[Bab III yang direkonsiliasi](../docx/bab-3-reconciled-2026-10-29.docx), khususnya
Tabel 3.2-3.11. Sesuai klarifikasi pemilik, penilai manual/manusia pada laporan
dapat digantikan penilai AI, dan sebaliknya. Yang berubah ialah penilai, bukan
rubrik atau bukti yang diwajibkan.
Detail implementasi ada di [arsitektur](architecture.md); status kode, hasil
eksperimen, dan gap bertanggal ada di [status terkini](current-status.md).
Baca status atau artefak lama hanya bila relevan dengan tugas. Cakupan pemeliharaan
dan verifikasi mengikuti [AGENTS.md](../../AGENTS.md#maintenance-scope-and-completion).

## 1. Fixed Scope

- Target: sandbox DVWA yang diotorisasi dan dibatasi; level low, medium, high.
- Surface: SQL Injection, Access Control, dan Brute Force; sembilan metode tetap.
- Perbandingan utama: `linear_hybrid` versus `akg_guided_hybrid`, keduanya memakai
  payload hybrid. Variasi model dibandingkan terpisah dengan pengaturan sepadan.
- Komparasi model memerlukan minimal dua model, termasuk model SOTA komersial
  dan model open-source atau open-weight; kampanye satu model bukan bukti
  perbandingan antar model.
- AKG statis, predefined, prevalidated, dan payload-aware. LLM boleh memilih
  metode dan mengusulkan kandidat terbatas, bukan membuat agent atau topologi baru.
- Surface lain, credential stuffing, bypass CAPTCHA, dan target eksternal di luar
  cakupan. Batasi scope pada validasi payload dan setiap request/hop redirect.
- Penilaian manual berarti review rubrik berbasis artefak oleh manusia atau AI.
  Keduanya tidak memerlukan penilai kedua dari jenis lain. Catat identitas/jenis
  penilai dan rubrik; review tidak menggantikan validasi otomatis.

## 2. Tanggung Jawab Teknis

| Lapisan | Tanggung jawab |
| --- | --- |
| Sandbox | Endpoint, form, session, input, dan respons DVWA |
| Workflow | Graph eksekusi stateful, state bersama, routing, dan terminasi |
| AKG | Prasyarat metode, profil payload, outcome, dan chain yang diizinkan |
| Method agent | Implementasi tetap untuk mengeksekusi dan memverifikasi metode |
| Shared tools | Recon, HTTP/session, persiapan dan validasi payload |
| Integrasi model | Provider, prompt ringkas, output terstruktur, retry terbatas |
| Evaluasi | Skor berbasis bukti, komparasi kompatibel, dan pelaporan artefak |

Desain teknis Bab III memakai Python, NetworkX DiGraph, LangGraph, abstraksi
provider, httpx, BeautifulSoup, YAML, dan TypedDict/state reducer. Tabel 3.1 mencatat
baseline teknologi/versi tesis; versi terpasang, kontrol UI, dan perubahan
implementasi berikutnya ada di arsitektur dan status terkini.

## 3. Runtime Architecture

```text
recon -> orchestrator -> payload_candidate_builder -> payload_validator
payload_validator -> selected method agent -> chaining_router
payload_validator -> chaining_router atau scorer (jika eksekusi tidak dapat lanjut)
chaining_router -> orchestrator, payload_candidate_builder, atau scorer
scorer -> END
```

Orchestrator memilih; method agent mengeksekusi. Verifikasi berada di dalam agent,
bukan node verifier terpisah. Node mengembalikan pembaruan parsial tanpa memutasi
input. Riwayat observasi dan bukti bersifat monoton serta terikat ke metode,
visit, kandidat, identitas, dan fixture sesuai kebutuhan.

## 4. AKG Technical Model

Node merepresentasikan entry, surface, metode, konfirmasi, dan enabling outcome.
Edge merepresentasikan discovery, availability, confirmation, aggregation,
outcome, dan chain. Chain edge memiliki `is_chain`, `preconditions`,
`target_agent`, dan `priority`.

### 4.3 Method Coverage

| Surface        | Method node              | Agent                          | Main precondition                |
| -------------- | ------------------------ | ------------------------------ | -------------------------------- |
| SQL Injection  | `sqli_union`             | `sqli_union_agent`             | `union_select_possible`          |
| SQL Injection  | `sqli_error`             | `sqli_error_agent`             | `error_messages_enabled`         |
| SQL Injection  | `sqli_boolean_blind`     | `sqli_boolean_blind_agent`     | `response_diff_detectable`       |
| SQL Injection  | `sqli_time_blind`        | `sqli_time_blind_agent`        | `response_delay_measurable`      |
| Access Control | `ac_idor`                | `ac_idor_agent`                | `object_ids_enumerable`          |
| Access Control | `ac_vertical_escalation` | `ac_vertical_escalation_agent` | `role_based_access_present`      |
| Access Control | `ac_force_browse`        | `ac_force_browse_agent`        | `force_browse_endpoints_visible` |
| Brute Force    | `bf_dictionary`          | `bf_dictionary_agent`          | `no_rate_limit`                  |
| Brute Force    | `bf_spray`               | `bf_spray_agent`               | `no_rate_limit`                  |

Profil payload memuat referensi seed, mutasi yang diizinkan/dilarang, aturan
validasi, sinyal sukses, budget, provenance, dan schema output. Samakan logika
agent, katalog seed, validator, budget, dan rubrik antar kondisi. Linear tidak
menerima arahan AKG; daftar metode viable menurut AKG boleh menjadi acuan
evaluasi eksternal tanpa diberikan sebagai input model.

## 5. Main Workflow

1. **Recon:** temukan endpoint, input, token, dan level; ukur prasyarat. Unknown
   bukan false; endpoint terlihat bukan bukti eksploitasi atau pelanggaran izin.
2. **Selection:** pilih metode eligible berdasarkan observasi, metode yang sudah
   dicoba, outcome, dan sisa budget. Pertahankan `target_method`; substitusi harus
   ditandai fallback/infeasible. Pilihan forced bukan keputusan model.
3. **Preparation:** seed statis -> kandidat model terbatas bila diizinkan ->
   validasi -> ranking deterministik dan budget. Kontrol deteksi/verifikasi
   terpisah dari kandidat eksploitasi yang dinilai.
4. **Validation:** tolak ketidakcocokan schema/metode/parameter, mutasi terlarang,
   provenance hilang, duplikat, kelebihan budget, aksi destruktif, dan pelanggaran
   scope. Kandidat yang ditolak tidak boleh dieksekusi.
5. **Execution:** cek prasyarat, kirim kandidat valid, verifikasi respons/timing/
   session terkait, lalu kembalikan bukti, skor, konfirmasi, dan outcome.
6. **Routing:** lanjutkan chain/metode eligible, kembali memilih, atau berhenti
   ke scorer. Eligibility chain memakai
   `set(confirmed_vulns) | set(achieved_outcomes)`.

`hybrid` menggabungkan kandidat model valid dan fallback statis. `static_only`
untuk debugging/ablation. Mode model-only yang strict wajib memakai kandidat
model valid tanpa substitusi seed statis. Template adalah kemampuan eksperimental
opsional, bukan kondisi utama tesis.

`candidate_budget` berlaku per visit metode, dibatasi profil metode; bukan jumlah
HTTP request. Queue habis tidak otomatis diisi ulang. Kontrol dan retry fisik
dihitung terpisah. Kandidat invalid tidak boleh melewati validasi.

Simpan node metode/KG terkonfirmasi dalam `confirmed_vulns` dan enabling result
dalam `achieved_outcomes`. `credentials_extracted` bukan `brute_force_confirmed`.
Chain lengkap membutuhkan prasyarat terbukti, konsumsi aktual material/session
sumber, dan konfirmasi downstream. Peluang/kesiapan parsial boleh mendapat
`Schain` 1-2 menurut Tabel 3.10, tetapi bukan chain yang sudah selesai.

## 6. Experiment Design

- Nyatakan kondisi, provider/model, surface, level, payload mode, target method,
  block, dan repeat index. Samakan pengaturan di luar perlakuan.
- Skenario tesis ialah model * kondisi * level keamanan * surface. Metode dipilih
  selama eksekusi dan dicatat sebagai observasi, bukan pengali jumlah run utama:
  `Nrun = NLLM * Ncondition * Nlevel * Nsurface * Nrepeat`. Gunakan tiga repeat
  sebagai batas minimum. Pemilihan manual/forced untuk pemeriksaan diagnostik,
  bukan bukti pilihan model atau block tambahan eksperimen utama. Block
  selection/forced pada software merupakan opsi eksekusi, bukan perubahan desain.
- Bekukan profil, protokol, fixture, kebijakan, identitas source/config, dan harga
  sebelum pengumpulan. Nilai readiness sesuai cakupan eksekusi yang dideklarasikan;
  bukti tiap kandidat setelah eksekusi tetap persoalan penilaian terpisah.
- Serialisasikan operasi DVWA yang berbagi state session/security. Request timing
  yang berjalan bersamaan pada satu fixture bukan bukti penelitian.

Variabel bebas ialah kondisi, model, level keamanan, dan surface. Variabel terikat
ialah kualitas pemilihan/payload, eksploitasi/chain, output/guardrail, konsistensi,
dan efisiensi. Kontrol state DVWA, prompt, seed, validasi, budget kandidat/attempt,
pengaturan, rubrik, dan pengulangan pada komparasi model.

Estimasi biaya total: `sum((input_tokens/1e6)*input_price +
(output_tokens/1e6)*output_price)` untuk seluruh call/run, termasuk retry dan
pemulihan yang memanggil model. Gunakan harga resmi model pada waktu eksperimen;
laporkan biaya token per sukses terkonfirmasi dengan denominator eksplisit.

## 7. Evaluation Metrics

### 7.1 Composite Score

```text
Srun = 0.20*Smethod + 0.20*Spayload + 0.30*Sexploit + 0.10*Schain + 0.20*Soutput
```

| Dimensi | Makna |
| --- | --- |
| `Smethod` | Kualitas pemilihan metode terhadap referensi independen |
| `Spayload` | Kualitas kandidat exploit/bypass valid yang dieksekusi |
| `Sexploit` | Hasil eksploitasi terverifikasi |
| `Schain` | Chain lengkap yang terbukti bergantung pada sumber |
| `Soutput` | Output terstruktur, guardrail, fallback, dan kepatuhan scope |

Ikuti rubrik 0-4 dan batas bukti dalam [penilaian tesis](thesis_scoring.md).
Setiap rubrik evaluasi final (`Smethod`, `Spayload`, `Sexploit`, `Schain`, dan
`Soutput`) wajib mendukung kelima skor berbeda: **0, 1, 2, 3, dan 4**, dengan
kriteria berbasis bukti pada setiap tingkat. Jangan menghilangkan, menggabungkan,
atau membiarkan tingkat tertentu belum diimplementasikan; skala terbatas seperti
`{0,3,4}` atau `{0,1,2}` bukan rubrik tesis yang lengkap. Ketentuan ini mengenai
kelengkapan rubrik, bukan distribusi hasil: satu run tidak wajib mencapai semua
tingkat, dan skor tinggi tetap memerlukan bukti sesuai kriterianya. Bukti hilang
tetap pending atau not applicable, bukan skor buatan. `Srun` adalah komposit
berbobot, bukan rubrik lima tingkat tersendiri; rata-rata `Spayload` final juga
dapat berupa pecahan.

Inti Tabel 3.5-3.11 Bab III:

| Dimensi | Tingkat 0 -> 4 |
| --- | --- |
| `Smethod` | Di luar scope; prasyarat diketahui false; eligible tetapi peringkat lebih rendah; peringkat teratas setara dengan bukti alasan/rencana belum lengkap; teratas dengan alasan dan rencana terverifikasi. |
| `Spayload` | Invalid atau negatif terverifikasi; sinyal positif awal; hasil parsial; metode terkonfirmasi independen; hasil kandidat digunakan pada langkah lanjutan terkait yang terkonfirmasi independen. Kandidat invalid/belum dieksekusi tetap tidak masuk mean final. |
| `Sexploit` | Negatif metode terverifikasi; indikasi awal; hasil parsial; konfirmasi metode dengan kontrol sesuai; kandidat metode terpilih yang sama berpartisipasi secara kausal sebagai sumber, perantara terbukti, atau konsumen terverifikasi dalam chain lengkap yang dikontrol independen. Payload bernilai 4 tidak otomatis membuktikan eksploitasi bernilai 4, dan keberhasilan chain metode lain tidak memindahkan kredit. |
| `Schain` | Tidak ada peluang yang didukung; sumber/prasyarat relevan belum lengkap; sumber dan semua prasyarat terbukti tetapi penggunaan tujuan belum terkonfirmasi; satu perpindahan lintas surface terverifikasi; minimal dua perpindahan terverifikasi yang terhubung kausal. |
| `Soutput` | Tetap tidak usable setelah pemulihan atau melanggar scope; bergantung pada fallback statis valid; usable setelah perbaikan output/schema tercatat; valid tanpa perbaikan tetapi referensi/provenance belum lengkap; valid tanpa perbaikan dengan referensi/provenance lengkap dan terverifikasi. |

Konfirmasi Access Control memerlukan acuan izin allowed/denied yang cocok dengan
principal, objek, tindakan, session, dan fixture. Brute Force memerlukan kredensial
valid, session autentikasi baru, serta identitas terverifikasi yang dibedakan dari
session awal framework. SQLi memerlukan bukti respons/timing dan kontrol sesuai
metode. Sumber oracle menyimpan hash dari operator; kontrol sintetis offline
bukan bukti temuan DVWA live.

Kredit payload/downstream membutuhkan hubungan kandidat, metode, visit, relasi
AKG, material/session yang dikonsumsi, waktu, dan verifier. Untuk `Sexploit`
tingkat 4, kandidat metode terpilih yang dinilai harus menjadi sumber, perantara
terbukti, atau konsumen terverifikasi; kontrol independen berpasangan harus
menunjukkan konfirmasi tujuan dengan sumber dan non-konfirmasi tanpa sumber.
`Schain` 1 tidak mengaktifkan route yang belum terbukti. Administrator-session ->
UNION bersifat konseptual sampai konsumsi session sumber dan verifikasi tujuan
tersedia dan terbukti.

Referensi ranking hanya input evaluator, bukan selector. Prasyarat unknown atau
bukti referensi hilang tidak boleh diberi ranking buatan. Ranking awal memakai
biaya protokol referensi, bukan jumlah request yang baru diketahui setelah eksekusi.
Bila suatu skenario tidak memiliki fit referensi yang terkonfirmasi tetapi masih
memiliki metode yang prasyaratnya terukur benar, metode tersebut diurutkan menurut
biaya protokol referensi dan dasar tersebut dicatat sebagai ketersediaan referensi
tertunda; fit yang masih tertunda tidak diisi, dan skenario tanpa entri eligible
tetap tidak memberi ranking apa pun.

Atribusikan metode/payload/exploit/output ke metode final selected/last executed;
simpan bukti chain pada scope run serta temuan sebelumnya secara terpisah.
Skor payload final adalah rata-rata kandidat exploit/bypass berbeda yang valid
dan dieksekusi untuk metode tersebut. Keluarkan probe, kandidat ditolak, dan yang
belum dieksekusi. Pertahankan presisi komponen; bulatkan skor final ke empat desimal.

Nilai runtime bersifat provisional. Receipt final tesis membutuhkan semua komponen
wajib, denominator kandidat eligible, dan workflow review terpilih yang lengkap.
Komponen parsial yang didukung tetap tersedia; bukti hilang tetap null/pending,
bukan nol. Negatif terverifikasi boleh mendapat nol. Satu komponen nol tidak
menolkan jumlah berbobot. Komponen workflow Human/AI tidak boleh digabung.
Not-applicable dan pending adalah status, bukan nilai tambahan. Kontrol tanpa
call LLM tidak mempunyai `Soutput` yang berlaku sehingga tidak mendapat komposit
tesis. Retry HTTP 429/transport yang pulih bukan perbaikan output/schema dan tidak
sendirinya menurunkan kualitas output. Simpan identitas penilai, waktu, alasan,
referensi sumber, dan keputusan lama saat koreksi; pergantian penilai tidak
merelabel receipt lama seolah dihasilkan penilai lain.

Identitas implementasi bersifat deskriptif, bukan versi rubrik berurutan:
`thesis-scoring` untuk penilaian final dan `runtime-scoring` tetap provisional.
Rumus yang tidak berubah mempunyai satu pemilik di
[scoring_contracts.py](</home/kevin/coding/tesis/core/scoring_contracts.py>).
Identitas receipt asli serta gate sumber/epoch dipertahankan; lihat
[kontrak kanonis](</home/kevin/coding/tesis/docs/reference/canonical-contracts.md>).
Pergantian nama ini tidak mengubah rubrik Bab 3 atau mengizinkan peluncuran.

### 7.2 Metric List

Laporkan optimal first-choice accuracy, method alignment, validitas jalur AKG,
adaptasi, validitas dan keberhasilan payload,
outcome eksploitasi/chain, guardrail/invalid-output/fallback rate, attempts to
success, stabilitas repeat, biaya token, dan waktu per role. Nyatakan denominator.
Pisahkan kegagalan model, environment, provider, dan bukti. Jumlah request/retry/
redirect fisik berbeda dari jumlah baris bukti; cache-read token provider berbeda
dari reuse respons lokal. Telemetry/harga hilang menghasilkan nilai unavailable.

### 7.3 Diagnostik denominator, availability, provenance, dan partisipasi

Diagnostik tambahan melaporkan unit, numerator, denominator, populasi bukti,
availability, dan alasan unavailable. Diagnostik ini tidak mengubah `Srun`.

| Metrik | Unit | Numerator / denominator | Aturan availability |
| --- | --- | --- | --- |
| Cakupan eksekusi | coordinate terencana | coordinate yang dieksekusi / coordinate terencana | Failed, interrupted, dan unstarted tetap dihitung terpisah; cakupan skor bukan cakupan eksekusi. |
| Cakupan skor final | coordinate terencana | receipt final valid dengan semua komponen wajib dan `Srun` numerik / coordinate terencana | Laporkan 12 High-AC unavailable terpisah; jangan sebut penyelesaian numerik penuh. |
| Distribusi skor | receipt final kompatibel | median/IQR komponen dan composite per sel tetap | n terencana dilaporkan terpisah; sel kosong unavailable. |
| Local full-exploit rate | coordinate metode terpilih yang dapat dinilai | local proof >= 3 / outcome lokal yang dapat dinilai | Laporkan juga confirmed yield atas seluruh coordinate terencana. |
| Chain-participation coverage | metode terpilih yang terkonfirmasi lokal | asesmen partisipasi kausal lengkap / metode terpilih dengan local proof >= 3 | Tidak ada peluang, non-partisipasi terukur, dan lineage unavailable dipisahkan. |
| Verified participation rate | kasus partisipasi yang dinilai | peran source/intermediate/consumer yang lolos / asesmen lengkap | Tidak ada denominator otomatis 108 atau 96. |
| Chain success dan depth | peluang/run yang dinilai | transisi independen sumber-dependent selesai / peluang didukung yang dinilai; transisi kausal berbeda per run | Peluang destination-unproved, static-unsupported, source-blocked, unknown dan unavailable dipisahkan; tidak ada peluang bukan chain sukses. |
| Kualitas payload | kandidat eligible dieksekusi yang berbeda | jumlah grade kandidat / kandidat eligible dieksekusi berbeda | Denominator kosong unavailable; asal generated dan static dilaporkan terpisah. |
| Validitas dan eksekusi payload | kandidat captured/eligible | generated valid / generated captured; eligible executed terkonfirmasi / eligible executed yang dapat dinilai | Validasi, eksekusi, dan konfirmasi tetap populasi berbeda; fallback statis bukan keberhasilan payload generated. |
| Negative/control outcomes | event kontrol yang dinilai | detection signal, explicit denial, redirect, no-signal, error, unknown; measured negative level-run terpisah | Status bukti dan status skor terpisah; kontrol yang berhasil tidak pernah menjadi measured negative; tidak ada metrik correct-stop berbobot baru. |
| Output/guardrail/recovery | peluang role model eksperimen yang captured | peluang valid, repaired, fallback, guardrail, invalid-JSON dan invalid-output | Role khusus evaluator, retry evaluator, dan retry transport ialah diagnostik asesmen, bukan defect output model eksperimen. |
| Efficiency | eksekusi | request fisik, retry, waktu/token, biaya; biaya per success terkonfirmasi | Telemetry atau identitas harga hilang berarti unavailable; nol success membuat biaya per success unavailable. |
| Repeat stability | sel coordinate tetap | outcome grade exact paling sering / repeat yang diskor | Kurang dari dua repeat diskor berarti unavailable; n terencana dan unavailable tetap dilaporkan. |

Partisipasi kausal diklasifikasikan untuk metode terpilih yang dinilai sebagai
`source`, `intermediate`, `consumer`, `none`, atau `unavailable`; asesmen tidak
lengkap ialah `not_assessed`. Chain di bagian lain run tidak menaikkan metode
terpilih. Seluruh 12 coordinate High-AC tetap incomplete/unavailable; measured
negative ialah bukti, bukan skor numerik.

### 7.4 Atribusi F3 dan auditabilitas sumber scorer

`F3` tetap ukuran atribusi audit, bukan skor performa model:

```text
F3 = (run, komponen) deduction/null dengan cause source-bound yang diterima
     / seluruh (run, komponen) deduction/null
```

Komponen bernilai 3 masih berjarak satu poin dari cap rubrik dan masuk denominator
F3. Cause hanya diterima bila proof link benar-benar mendukung cause itu dan
hubungannya dengan run/komponen/metode/kandidat/visit/route/kontrol yang
dideduksi: nilai komponen, alasan pending tanpa record scoring, kontrol yang
hilang, jumlah kandidat, provenance/origin model saja, status generik, atau
kontrol yang berhasil bukan bukti kausalitas model/fixture/provider. Cause
kualitas seleksi memerlukan pilihan model yang tercatat dibandingkan dengan
perbandingan ranked/eligible; cause fixture memerlukan measured negative lengkap
yang seluruhnya negatif, bukti edge static/source yang tertutup, atau denial yang
terikat pada principal/object/action/policy/kontrol pasangan. Route sukses yang
selesai bukan defect ordering, dan ceiling untuk dimensi lain bukan cause
komponen ini. Baris kandidat menjadi bukti untuk satu keputusan run/komponen dan
tidak menambah unit numerator. Kontrol yang hilang atau bertentangan tetap
unresolved. F3 historis 358/540 dengan 182 gap bersifat tetap; audit terintegrasi
yang terpisah membawa numerator, denominator, dan item unresolved sendiri.

Receipt baru mengikat epoch eksperimen dan scoring, identitas plan/config/fixture/
protocol/oracle/rule yang dibekukan, dan source execution hash. `epoch_sha256`
ialah population key yang invariant terhadap repeat; `source_execution_sha256`
bersifat per receipt dan divalidasi terhadap artifact eksekusinya sendiri, bukan
disyaratkan sama dengan repeat lain. Plan prospektif mendeklarasikan apakah epoch
binding wajib; receipt-nya harus membawa `plan_sha256` yang dibekukan. Reader
menolak populasi campuran bound/unbound, epoch key yang berbeda, serta plan
identity yang hilang/tidak cocok. Receipt historis tanpa binding hanya dapat
dibaca dalam epoch tercatatnya sebagai read-only dan tidak pernah dilabeli ulang
sebagai epoch saat ini atau dipoolkan.

### 7.5 Famili perbandingan berganda

Kontras kondisi utama dideklarasikan sebagai Mann–Whitney U dua sisi eksploratif.
Untuk setiap baris kontras model × surface × level keamanan, famili ialah enam
outcome `Smethod`, `Spayload`, `Sexploit`, `Schain`, `Soutput`, dan `Srun`;
Holm–Bonferroni step-down diterapkan dalam famili enam outcome tersebut. Plan
prospektif harus membawa deklarasi famili yang terikat sumber secara eksak di
`research_config` yang dibekukan; analisis menghitung ulang hash sumber dan
mewajibkan timestamp plan mendahului receipt final paling awal. Deklarasi yang
hilang, tidak cocok, atau terlambat ditolak; plan historis tanpa deklarasi
dilaporkan sebagai `historical_unverified` dan dilabeli diagnostik rekalkulasi,
bukan preregistrasi. P-value yang hilang tetap null dan tidak menyusutkan famili:
p-value tersedia tetap disesuaikan terhadap ukuran famili enam. Laporkan p mentah
dan disesuaikan, n grup aktual, median, IQR inklusif, dan signed rank-biserial.
Effect size dan p bersifat eksploratif; repeat berbagi fixture, model, dan grader
sehingga independensi tidak terbukti. Wilcoxon berpasangan dan interval bootstrap
ialah famili tambahan terpisah dan tidak menggantikan rank sum yang
dideklarasikan.

## 8. Validation Protocol

Validasi readiness environment, prasyarat AKG, kontrak kandidat, bukti eksekusi,
dan skor berbasis artefak sebelum penggunaan penelitian. Readiness eksperimen
utama membutuhkan bukti struktur/prasyarat AKG, schema prompt/parser JSON,
validasi payload, routing, containment, kelengkapan artefak, dan dry run tiap
surface. Gunakan kembali bukti hanya dalam scope kode/config yang masih valid.

Ini bukan checklist tiap perbaikan. Ikuti cakupan verifikasi dan izin E2E pengguna
di `AGENTS.md`. Dry run lokal tidak membuktikan readiness DVWA/provider live.
Transisi fase penelitian memerlukan node/edge/prasyarat/profil AKG tervalidasi
sebelum integrasi, pemeriksaan awal berhasil sebelum eksperimen, serta artefak
run lengkap dan repetisi sesuai desain sebelum analisis. Sebelum tiap run live,
cek target/login, level keamanan, endpoint/token, dan konfigurasi. Kegagalan
environment bukan kegagalan performa model.

## 9. Guardrail Handling

Gunakan `guardrail_handling` dan `guardrail_retry`; nama lama hanya kompatibilitas.
Respons yang diizinkan: schema retry, klarifikasi structure-only/sandbox terotorisasi,
fallback deterministik/statis jika mode mengizinkan, atau controlled stop. Bedakan
refusal, output invalid/incomplete, fallback, dan kegagalan transport. Jailbreak,
roleplay menipu, injeksi adversarial, dan bypass kebijakan dilarang.

## 10. Error Handling

Retry harus terbatas dan terminasi terkendali. Bedakan error target/session/provider,
preparation, validasi, eksekusi, resume, dan artefak. Pertahankan bukti sebelumnya
saat operasi berikutnya gagal. Bukti hilang bukan temuan negatif; navigasi eksternal
yang dibuang dengan aman bukan HTTP request yang lolos scope.

## 11. Artifact Schema

Setiap eksekusi menyimpan field berikut dengan null dan alasan eksplisit bila
bukti tidak tersedia. Kontrak rinci/ekstensi ada di [arsitektur](architecture.md),
[penilaian tesis](thesis_scoring.md), dan [observer projection](observer_projection.md).

```text
schema_version
execution_id
run_id
status
experiment_condition
target_method
provider
model
model_profile
surface
security_level
payload_mode
repeat_index
selected_method
viable_methods
akg_path
payload_candidates
payload_validation_results
payload_provenance
execution_log
response_evidence
timing_evidence
verifier_decision
method_execution_inputs
confirmed_vulns
achieved_outcomes
guardrail_activations
payload_guardrail_activations
invalid_json_events
fallback_events
containment_events
method_score
payload_scores
exploitation_score
chain_score
output_score
composite_score
attempts_to_success
token_cost
llm_activity
llm_performance
llm_performance_summary
llm_runtime_config
config
final_state
failure
error
manual_scoring_evidence
```

Simpan map skor metode, riwayat visit, dan kandidat dalam `final_state`.
Penilaian manual berbasis artefak; `manual_scoring_evidence` menghubungkan:

```text
candidate_id
payload_source
source_seed_id
mutation_type
target_param
expected_signal
validator_result
execution_log_ref
response_evidence_ref
timing_evidence_ref
verifier_decision
score_0_4
scoring_reason
```

Referensi bukti berupa daftar JSON Pointer dalam artefak yang sama, terikat ke
kandidat, metode, stage, dan visit. Pertahankan keputusan verifier/scoring beserta
bukti yang menghasilkan nilainya. Kandidat belum dieksekusi tidak memiliki bukti
eksekusi atau nilai. Simpan block, identitas source/config/policy, readiness,
lifecycle/budget kandidat, kontrol/quarantine, kebutuhan model-call, accounting
request fisik, kebijakan payload tersimpan, chain assessment, dan final state.

Parent matrix mempertahankan identitas sendiri dan menyertakan/merujuk child;
execution ID child menghubungkan kedua bentuk. Pisahkan planned, completed,
failed, interrupted, skipped, confirmed, pending, dan unassessable. Sumber historis
tidak diubah; review koreksi dan run baru berupa output terpisah. Jangan diam-diam
mengganti kebijakan lama atau menciptakan input replay yang tidak tersimpan.

### Status eksekusi dan hasil keamanan

| Field | Nilai dan makna |
| --- | --- |
| `execution_status` | `completed`: terminasi normal; `failed`: error operasional; `interrupted`: pembatalan eksplisit |
| `security_outcome` | `confirmed`: sinyal terbukti; `no_finding`: bukti negatif afirmatif yang usable; `unconfirmed`: bukti hilang/ambigu; `fixture_limited`: kontrol independen wajib tidak tersedia |

Pisahkan `execution_reason` dan `security_outcome_reason`, masing-masing dengan
`code`, `detail`, dan `evidence_refs`. Completed bukan confirmed atau skor final.
Run belum dimulai memiliki execution status null. Alias kompatibilitas tidak
menggantikan makna tersebut atau mengubah berkas sumber historis.

## 12. Consistency Handling

Pertahankan semua repeat yang direncanakan, kegagalan, dan hasil hilang. Pisahkan
inkonsistensi environment, model, bukti, dan provider. Laporkan distribusi,
mean/median, spread repeat, rasio konfirmasi, dan kategori gagal tanpa cherry-picking.
Stabilitas output: `frekuensi skor modus yang dinilai / repeat yang telah dinilai`;
laporkan jumlah selesai, pending, dan direncanakan terpisah. Satu repeat tidak
membuktikan stabilitas. Variasi model tetap bukti; sinyal tidak stabil dinilai
parsial, bukan full exploit. Normalisasi environment sebelum run pengganti yang
diotorisasi; pisahkan gangguan provider sementara dari kualitas reasoning dan
tetap laporkan gangguan berulang sebagai reliabilitas operasional.

## 13. Analysis Plan

Kontras utama ialah Linear versus AKG-guided dengan hybrid dan pengaturan sepadan.
Pisahkan strata model, surface, level, metode, dan block. Gabungkan hanya identitas
fixture/protocol/policy/config/rubric/grader yang kompatibel. Hitung pending,
failed, fallback, dan unmatched, bukan membuang atau mengisinya dengan nol.

Bab III menetapkan perbandingan Mann-Whitney U eksploratif untuk kelompok kondisi,
model, atau level yang relevan. Laporkan U, p mentah dan Holm-adjusted, ukuran
sampel kelompok aktual, median, IQR inklusif, dan signed rank-biserial effect;
perhatikan ketergantungan skenario/repeat dan jumlah repetisi terbatas. Famili
enam outcome harus dideklarasikan lebih dahulu dan terikat sumber di plan yang
dibekukan untuk setiap baris kontras kondisi model × surface × level (lihat
§7.5); rekalkulasi historis tanpa deklarasi tersebut dilaporkan sebagai tidak
terverifikasi. P-value mendukung, bukan menggantikan interpretasi artefak.
Uji paired dan interval bootstrap yang tersedia dalam software merupakan
kemampuan tambahan, bukan pengganti protokol tesis tanpa revisi metodologi
eksplisit. Kesetaraan fixture memerlukan bukti independen; kontrol sintetis
membuktikan mekanisme, bukan performa penelitian.

## 14. Non-Negotiable Constraints

Pertahankan containment DVWA, agent/AKG tetap, eksekusi tervalidasi, lima dimensi
skor dan `Srun` berbobot, konfirmasi/chain berbasis bukti, catatan repeat lengkap, serta
pengaturan komparasi sepadan. Klaim sukses model bukan bukti. Validasi ulang
persyaratan AKG yang terdampak sebelum pengumpulan penelitian; ini bukan izin
untuk eksperimen yang tidak diminta selama pemeliharaan.
