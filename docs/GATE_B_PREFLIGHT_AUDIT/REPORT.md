# Gate B logging/preflight delta — bağımsız çevrimdışı denetim

23 Ekim 2026. HEAD: `934ba61e2ba7b496134e13fc1b4d4ce0248e2621`.
İncelenen runner SHA256: `777609cb2e0da6828b801310867427f36a1ef45a895c73c0a7700cc20236d06e`.
Önceki kabul edilen runner: `a245810c3d0c62e06a522479e69a613896e565b8e47e282810bc6660cbf2b60e`.

**Sonuç:** Dar puanlama/kredi kabulü korunuyor; metadata eklenmesi yararlı. Ancak bu sürüm otomatik kimlik ön kontrolü ve kesintide tüm tamamlanmış model yanıtlarını koruma kapısını karşılamıyor. GPU koşusuna hazır kabul etmiyorum. EXPECTED yeniden açılmadı; önceki anlam kabulü geri alınmadı.

Önceki `GATE_B_CREDIT_FIX_AUDIT/FREEZE.json` içindeki 14 dosyadan yalnız runner değişmiş. Diğer 13 dosya, izlenen ham arşiv ve EXPECTED korunmuş. `_source_hashes()` 13 kaynak için doğru mevcut hash'leri üretiyor; bunların beklenen freeze ile **çalışma anında karşılaştırılması yok**. Kaynak/hamlar değiştirilmedi. İnceleme AI tarafından, önceki sonuçlar bilinerek yapıldı; insan uzman onayı veya canlı test değil.

## Soruların yanıtı

**(a) Puanlama:** İncelenen yollar aynı puanlama projeksiyonlarını veriyor. AGENTIC `model`, `truncated_fallback`, `parsefail_fallback`, `budget_fallback`, `invalid_probe_fallback` karşıörnekleri önceki kanıtla eşleşti. Dört fallback model-ham `correct=0`; normal doğru model sonucu `correct=1`. Guard `whole_correct=1` ayrı kaldı. SINGLE `length` model-ham kredi almıyor. Metadata skor hesabına katılmıyor. Bununla birlikte logging/ön kontrol I/O'su kesinti davranışını etkileyebilir; “çalışma davranışının tamamı değişmedi” denemez.

**(b) Dört alanlı dönüş:** Gerçek `_ollama` yardımcısı sahte HTTP zarfıyla sınandı; parsed/done_reason/content/metrics doğru. SINGLE ve AGENTIC unpack yolları, metriklerin kayda taşınması ve dry-run'ın boş metrics kullanması geçti. Dry-run gerçek `_ollama` çağırmadı.

**(c) Digest:** `model_runner.py:351–363` yalnız uyarı üretiyor. Sahte mismatch koşusunda `digest_match=false` olmasına rağmen bir çağrı tamamlandı ve normal skor üretildi. `--expect-digest` verilmezken `not_found` yanıtı bile `digest_match=true` oldu. Bu değer doğrulanmış eşleşme anlamına gelmiyor. Prefix kontrolü tam digest eşitliği değil. `/api/tags` anlık envanter bilgisidir; tek başına her cevabın aynı ağırlıkla üretildiğini veya Ollama sürümünü doğrulamaz.

**(d) Kalıcılık:** JSONL tamamlanan senaryoları flush ederek yararlı koruma sağlıyor; her model turunu korumuyor. AGENTIC tur kayıtları bellekte tutuluyor (`:260`), senaryo bittiğinde yazılıyor (`:309`). İkinci tur timeout'unda ilk tamamlanan yanıt ve aradaki yeni gözlem nihai JSON/JSONL'de yok. `aborted` koşu hatasını gösteriyor fakat kaybolan yanıtı geri getirmiyor. `srv.shutdown()` final yazımlardan önce ve korumasız (`:405`); sahte shutdown hatasında final JSON ve final metadata oluşmadı.

## Dar hata enjeksiyonları

| Sahte koşul | Gözlenen kayıt/sonuç |
|---|---|
| Digest farklı | 1 sahte çağrı; mismatch false, skor var, gönderim engeli yok |
| Beklenen digest yok + model bulunamadı | 1 sahte çağrı; digest_match true |
| SINGLE ikinci senaryoda timeout | İlk tamamlanan satır JSONL'de var; final JSON yalnız meta, single bölümü yok |
| AGENTIC ikinci turda timeout | İlk tamamlanan model yanıtı kayboluyor; JSONL yalnız başlangıç/final meta |
| Shutdown exception | Önceki tamamlanan satır JSONL'de var; final JSON/meta yok |

Ek statik sınırlar: JSONL son yazım/kapatma hataları yutuluyor (`:409–413`); “yazıldı” mesajı final yazım gerçekleşmeden basılıyor. Dosya adları saniye çözünürlüklü ve `w` ile açılıyor; aynı çıktı yolunda aynı saniyede iki başlatma üzerine yazabilir (bu çakışma ayrıca çalıştırılmadı). Flush, fsync veya güç kaybı garantisi değildir. Final JSON atomik yazılmıyor. Try bloğundan önceki kurulum hataları kapsam dışında.

Metrikler tam ham sağlayıcı zarfı değildir: seçilmiş sayaçlar, süreler, model adı ve done saklanıyor; thinking ve kalan zarf alanları atılıyor. Gönderilen tam istek de yeni kayıtla saklanmış olmuyor. `total_model_calls` gönderim girişimi sayacıdır; timeout halinde sunucuda tamamlanmış çağrı sayısı diye yorumlanmamalı. Bunlar bu turun kanıt sınırlarıdır; yeni model davranışı sonucu değildir.

## Sonraki tek adım

Mevcut runner'da yalnız bu iki açığı dar biçimde kapat: canlı koşuda beklenen tam digest ve kaynak kimliği doğrulanmadan gönderme; her tamamlanan model yanıtını bir sonraki turdan önce kalıcılaştır ve final kayıt yolunu shutdown hatasından ayır. Eksik/okunamayan kimlik “eşleşti” sayılmamalı, kayıt hatası açık olmalı. Aynı sahte mismatch ve ikinci-tur-timeout/shutdown karşıörnekleriyle doğrula. Yeni gold, framework veya model koşusu gerekmiyor.

Tekrar üretim: `python3 -B docs/GATE_B_PREFLIGHT_AUDIT/check_offline.py`. Bu denetim kaynak sürümünü hash ile sınırlar, socket connect/bind'i engeller; server, transport ve Investigation gözlemleri sahtedir. `EVIDENCE.json` çıktıları içerir. Gerçek model/HTTP hedefi/SSH/indirme/kiralama yok; geniş test, commit/push yok. Önceki kabul freeze'i değiştirilmedi.
