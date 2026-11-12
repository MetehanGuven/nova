# Gate B — son üç kenarın çevrimdışı denetimi

23 Ekim 2026. HEAD `934ba61e2ba7b496134e13fc1b4d4ce0248e2621`; mevcut kullanıcı değişiklikleri korundu.

**Kabul: İstenen (a)–(e) kontrolleri PASS. Doğrulanan tam manifest + geçerli tam SHA256 digest + `--allow-unverified` yok konfigürasyonunda bu çevrimdışı kabul kapısında başka engel bulunmadı.** Bu sonuç canlı GPU/runtime/kaynak veya model yeterlilik onayı değildir.

- Runner SHA256: `60d9203cfb57f175e227876e274c0f3de47cb1e25a30c5965009a723fc89e4be`.
- Manifest SHA256: `fea123ace66fe0bc5a7877b705fd4dcc2d5970a884ad158b57d82e38ed475ad1`.
- Manifestin 13 dosyası gerçek kaynak hash'leriyle eşleşti. Önceki `317f8b5b...` denetiminden yalnız runner değişmiş; diğer 12 kaynak, EXPECTED ve izlenen `_pod_archive` dosyası aynı. Önceki kanıt ve freeze dosyaları korundu.

| Kontrol | Sahte transport sonucu |
|---|---|
| (a) `{}` manifest | 13 `missing_in_manifest` farkı, mismatch, identity false, **0 çağrı**, blocked JSON, SystemExit(2) |
| (b) 12 karakter digest prefix | mismatch, identity false, **0 çağrı**, blocked JSON, SystemExit(2) |
| (c) Kimlik engeli + shutdown exception | **0 çağrı**, blocked JSON mevcut, SystemExit(2); shutdown hatası konsolda |
| (d) Aynı süreçte ikinci main | İlk ve ikinci koşuda ilk dispatch öncesi completed=0; her koşu sonunda attempts=1/completed=1 |
| (e) Tam manifest + geçerli tam digest, override yok | identity true; normal SINGLE akışı, 1 sahte çağrı, final JSON |

Ek olarak yeni kapsam kontrolünün eksik tek dosya ve fazladan bilinmeyen dosya dalları mismatch verdi. Eksik beklenen digest, not_found ve unavailable hâlâ unknown. Testler gerçek main/_ollama üzerinden sahte urlopen/server/thread ve önceki dondurulmuş in-memory olgularla yapıldı; socket connect/bind engellendi. Gerçek HTTP hedefi veya model başlatılmadı. Önceki turda geçen AGENTIC/puanlama test serisi gereksiz yere tekrarlanmadı.

**Dar doğruluk notu:** “Yalnız 64 hex kabul edilir” iddiası kodla birebir örtüşmüyor. `_digest_status` eşitlik ve `len(expect) >= 64` kontrol ediyor; tam 64 uzunluk/hex alfabesi kontrolü yok. Eşit 64 adet `z` veya eşit 65 adet `a` helper'da match oluyor. Prefix açığı kapanmış; ancak genel SHA256 biçim doğrulayıcısı tamamlanmış sayılmaz. Bu denetimin kabulü gerçek, geçerli 64-hex digest içindir; bu not o sabit konfigürasyonu engellemez. CLI yardımında kalan “tam veya prefix” metni de güncel davranışı anlatmıyor.

Sonraki tek adım, kullanıcı ayrıca koşuyu başlatmayı seçerse, uzak ortamda bu manifest hash'ini ve gerçek tam model digest'ini doğrulayıp override kullanmadan mevcut koşuyu uygulamaktır. Canlı sürüm/kaynak/bütçe/kapatma kontrolleri atlanamaz; bu tur yapılmış sayılmaz. Önceki raporlardaki kalıcılık ve ham zarf kapsamı sınırları devam eder; genel hata-kapsamı garantisi verilmez.

Kanıt: `EVIDENCE.json`; dar tekrar üretim: `python3 -B docs/GATE_B_PREFLIGHT_FINAL_AUDIT/check_offline.py`. Üretim/deney kaynaklarına, girdilere, beklentilere ve ham sonuçlara dokunulmadı. Yalnız bu denetim/devir kaydı eklendi; commit/push, SSH, indirme, gerçek API veya ücretli işlem yok. AI denetimi; kör veya insan uzman onayı değil.
