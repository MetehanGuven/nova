# Gate B — preflight/kayıt düzeltmesi denetimi

23 Ekim 2026; Nova HEAD `934ba61e2ba7b496134e13fc1b4d4ce0248e2621`. Kullanıcı değişiklikleri korundu. novai_claude ayrı Git deposu değil; kaynak kimliği dosya hash'leriyle incelendi. Gerçek HTTP hedefi, model, SSH, indirme veya kiralama başlatılmadı.

**Karar: İstenen dört dar kabul kontrolü PASS. Aşağıdaki tam manifest + tam digest + override kapalı + yeni tek CLI süreci koşullarıyla bu iki bulgu açısından kontrollü GPU koşusuna koşullu kabul.** Genel fail-closed sağlamlığı veya canlı ortam uygunluğu eksiksiz doğrulanmış değildir. Önceki EXPECTED/model-kredisi kabulü korunuyor; bu bir model yeterlilik sonucu değil.

## Kimlik ve kapsam

- Runner: `317f8b5bfd14e5ef4429a6988a87ccfa5cef9d68502b49e2de65a896b588966a`.
- Önceki `777609cb...` denetimindeki 14 dosyadan yalnız runner farklı; diğer 12 kaynak + izlenen ham arşiv aynı. EXPECTED önceki bağımsız incelemeyle aynı.
- Yeni `gate_b/FREEZE_MANIFEST.json` 13 kaynak dosyasının tamamını ve gerçek hash'lerini içeriyor. Manifest SHA256: `8eb37b4959e5c4e9938155982027e3980887ddbd9f7528cfdc3ce641f1c9b893`.
- Bu manifestin tamlığı burada **ayrıca doğrulandı**; runner'ın her manifest için bunu yaptığı varsayılmamalı. Önceki freeze ve ham kayıtlar değiştirilmedi.

## Dar karşıörnekler

Gerçek `main`, `_ollama`, `run_agentic` yolları; sahte server/thread/urlopen ve önceki dondurulmuş olguları kullanan in-memory Investigation ile sınandı. Socket connect/bind engelli. Aşağıdaki çağrılar yalnız sahte transport sayılarıdır.

| Durum | Sonuç |
|---|---|
| Digest mismatch | `identity_ok=false`, 0 çağrı, blocked JSON, `SystemExit(2)` |
| Digest not_found / unavailable | Her ikisi unknown, 0 çağrı, blocked JSON, `SystemExit(2)` |
| Beklenen digest verilmedi | unknown; match sayılmadı; 0 çağrı, blocked JSON |
| Manifest verilmedi / kaynak hash'i farklı | Her ikisinde 0 çağrı ve blocked JSON |
| Tam doğrulanan manifest + eşleşen tam digest | 1 sahte çağrı; normal sonuç, `identity_ok=true` |
| AGENTIC ikinci tur timeout | İlk yanıt content/metrics/turn_index=1 ile JSONL'de; attempts=2, completed=1; aborted final JSON var |
| Başlamış koşunun sonunda shutdown exception | Final JSON önceden atomik yazılmış; sonuç korunuyor; shutdown hatası konsola yazılıyor |
| Kesik AGENTIC conclude | truncated_fallback, model correct=0; guard whole_correct=1 ayrı; tur ve senaryo kaydı var |

`--allow-unverified` bilinçli bypass olarak çalışıyor: identity false kalıyor, allow_unverified true yazılıyor ve çağrı yapılıyor. Bu mod kabul edilen GPU konfigürasyonuna dahil değil.

## Kalan sınırlar / yeniden üretilen kenar durumları

1. **Manifest kapsamı doğrulanmıyor** (`model_runner.py:86–99`). Yalnız manifestteki anahtarlar karşılaştırılıyor. `{}` sahte manifesti source match / identity true ile bir çağrıya izin verdi. Eksik dosyaların da reddedilmesi gerekir; mevcut tam manifestin hash'inin ayrıca kontrol edilmesi bu belirli koşunun önkoşuludur. Digest karşılaştırması prefix kabul etmeyi sürdürüyor; bu kabul için kısaltılmamış tam digest kullanılmalı.
2. **Blocked yolunda shutdown hâlâ yazımdan önce** (`:405–413`). Kimlik uyuşmazlığı + shutdown exception birleşiminde çağrı 0 kaldı fakat blocked JSON oluşmadı. Normal çalışmış koşunun final yazım düzeltmesi geçti; tüm çıkış yolları için garanti yok.
3. `_CALLS['done']` main başında sıfırlanmıyor (`:370–371`). Aynı Python sürecinde iki main çağrısında ikinci koşunun attempts=1/completed=2 olması yeniden üretildi. Yeni bir CLI sürecinde sayaç başlangıcı 0; kabul yalnız bu normal kullanım için. completed, çözümlenmiş sağlayıcı zarfı sayısıdır; semantik/şema başarısı değildir.

Önceki kayıt sınırları devam ediyor: JSONL flush güç kaybı garantisi değil; tamamlanmamış senaryonun tam olguları/transcript'i veya tam gönderilmiş istek her tur satırında yok (gathered profil adları var). Yarım mod final JSON'da bulunmayabilir; JSONL birlikte alınmalıdır. Metrikler seçilmiş zarf alanlarıdır, tam ham zarf/thinking kaydı değildir. Saniye tabanlı aynı çıktı adına tekrar başlatma üzerine yazabilir; aynı çıktı yolunda çakışan tekrar başlatma kabul kapsamı dışında. Hata durumunda atomik yazım garantisi disk kalıcılığı veya Pod kapatma garantisi olarak yorumlanamaz.

## GPU öncesi kararın sınırı

Bu sürümün, burada hash'i doğrulanan tam manifestle, beklenen **tam** model digest'iyle, `--allow-unverified` olmadan ve yeni CLI sürecinde çalıştırılmasında, istenen dört karşıörneğin ortaya koyduğu ek bir engel kalmadı. Canlı digest/env/runtime, kaynak kapasitesi ve harcama/kapatma ön kontrolleri bu çevrimdışı denetimde yapılmış sayılmaz. Yeni bir koşu bu tur başlatılmadı. Başka manifestler ve tüm hata yolları için “iki açık her durumda tamamen kapandı” denemez; yukarıdaki dar eksikler ayrıca kayıtlıdır.

Kanıt: `EVIDENCE.json`; tekrar üretim: `python3 -B docs/GATE_B_PREFLIGHT_FIX_AUDIT/check_offline.py`. Yalnız değişen yollar için sahte kontroller; geniş test yok. Üretim/deney kaynakları, beklentiler ve ham sonuçlar değiştirilmedi. Commit/push yok. Bu AI denetimi kör veya insan uzman onayı değildir.
