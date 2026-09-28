# Nova devir notu — 2026-09-28

Depo: https://github.com/MetehanGuven/nova — PRIVATE origin/main; normal push, geçmiş yeniden yazılmadı. `9136e70` üzerine bu tur uygulandı. `20a4e5a`: kabul izolasyonu/checkpoint yarış düzeltmesi. Runtime veri, bundle ve görseller Git dışında.

## Doğrulanan ürün

- Tek ana sohbet; solda proje/konuşmalar; sabit composer, okunabilir onay/kaynak/rapor, katlanmış teknik ayrıntılar. Karanlık tema, boş/disabled/busy/error/odak durumları düzeltildi. Gerçek paketli NovaAcceptance.app üzerinde görsel inceleme ve Enter/Shift+Enter kabulü yapıldı; ayrıca screen reader kabulü yapılmadı.
- IP: onay → native Tauri prepare-only production API (henüz experiment/job/executor yok) → authenticated Viewer → gerçek görüntü decode/paint/görünürlük → terminal API → aynı session/proje/mesaja değerlendirilen IP kanıtı. Viewer hazır değilse komut başlamaz; sahte yazma animasyonu yok. TTL/replay/global emergency/scope/onay/clearance/job/ExperimentRunner/Gates korunur.
- Paketli gerçek Kali testi: `s-kali-062def9f09`, `/bin/ip -brief address`, canlı görüntü/0 job ve sonra yeni görev banner'lı qterminal/çıktı görüldü. Native ready/request epoch-ms `1790587621676`: aynı milisaniyede sıralı çağrılar. Kabul profilinde 24 görüntü ve `visual/ip-sequence.json`; timestamp screenshot isteğinin başlangıcıdır. `ip-sequence-1790587621629.png` canlı/0 job, `ip-sequence-1790587634307.png` yeni task/çıktı. Önceki API başarısı görsel kabul sayılmadı; yeni yürütme sıra değişikliği içindi.
- Viewer Close Console kusuru düzeltildi: event içinde senkron destroy/unlisten kaldırıldı; native/JS çift kapatma ayrıldı. Son pakette kapanıştan sonra başka projeye geçiş başarılı.
- Kaynak edinme salt okunur/bounded/SSRF kontrollü; URL/zaman/hash/alıntı/satır provenance. URL veya sayfa içeriği yetki değildir. Eksik/çelişkili kapsam/izin soru ve yürütme engeli verir. Gerçek Mozilla web bug bounty sayfası 200 edinildi; ayrı kapsam kaynağı gerektiğinden CLARIFICATION_REQUIRED. Dinamik program kapsamlarının eksiksiz çıkarıldığı iddiası yok.
- Paketli owned fixture: ayrı Mac program/hedef → proje onayı/politika → controlled Chrome/CDP/Gates → 3 gerçek HTTP gözlemi (200/200/403), 0 doğrulanmış bulgu, kanıtlı yerel rapor. Gözlem/bulgu/kayıtlı hipotez ayrı. Burp 8080/Kali loopback hedef değil. Kaynak-only okuma ve aynı projenin SQLite raporunu okuma da paketli doğrulandı; yeni kampanya üretmez. Görsel: `visual/final-chat-report.png`.

## Amaç, persistence ve güvenli kabul

`docs/TASK_CONTRACTS.md`: amaç/hedef/ortam/capability/kapsam/beklenen kanıt sunucuda bağlı. Yakın komut fallback yok; exit 0 tek başına başarı değil. Uzak hedef IP isteği Kali ortamından ayrı tutulur; hedef/kapsam/capability ve ham IP adresi/arayüz/aile kanıtı değerlendirilir; kesilmiş worker tamamlandı sayılmaz. Belirsiz ağ cihazları/ortam/kapsam soru; açık Kali keşfi, Mac IP, arbitrary shell/public IP/aktif web testi desteklenmiyor. Birleşik amaçlar netleştirilir. Ortam-only cevap aynı konuşmanın eksik alanını doldurur; fresh proposal/onay gerekir. “Evet” yetki değildir. Genel LLM planner bağlı değil; konservatif deterministic fallback, model indirilmedi. Son packaged uzak hedef IP isteği UNSUPPORTED/no execution; yeniden açılışta aynı mesaj geri geldi. Durum satırı yalnız en son isteği anlatır, eski başarılı task sonucunu yeni reddedilmiş isteğe taşımaz. Uzun amaç/hedef kartı metin sarımı gerçek pakette düzeltildi (`visual/final-remote-target.png`).

Authoritative SQLite v16 korunuyor, localStorage tam geçmiş kaynağı değil. Yeni migration yok. İzole v15→v16 üç tekrar açılışında eski kayıt/ilk backup korundu; offline geri dönüş `docs/SQLITE_V16.md`. Tam app/backend kapanışından sonra izole 2 proje/5 konuşma/27 mesaj/3 task satırları birebir aynı; eski öneri yürütülemez. History initialization tek Promise.

Önceki default DB v16/üç boş sohbet nedeni: GUI aracının kapalı production app'i environment olmadan açması. Artık ayrı bundle ID + kalıcı marker/sentinel + sabit geçici DB/control; invalid/missing marker veya symlink fail-closed (`tools/prepare_acceptance.py`). Backend DB/control eşleşmeleri true; kullanıcı/kabul session kesişimi 0. Kullanıcı backup/control değişmedi; backup'taki 23 tablo satırı korunuyor, ilave önceki kayıtlar silinmedi. Immutable ana dosya/WAL farkından tüm kullanıcı DB byte-identik denmez. Ayrıntı: `docs/ACCEPTANCE_ISOLATION.md`.

Son doğrulanan bundle `/Applications/Nova.app` olarak kuruldu; önceki paketler korundu; son backup `/Applications/Nova.app.previous-20260928-135114`. Kurulan ve build edilen binary hash eşleşmesi doğrulandı; production kullanıcı profili kabul için açılmadı.

## Testler / kalan sınırlar

Regresyon 300 passed/2 live-opt-in skipped; ek checkpoint/controlled executor/Viewer paketi 139 passed. Son plan/UI/Viewer alt kümesi 212 passed/1 skipped; context dahil task contracts 25 passed; son IP/program alt kümesi 48 passed/2 skipped. Devam turunda uzak hedef ayrımı: task contracts/IP 72 passed/1 skipped; hedef/kapsam sonuç ölçütü ve UI 128 passed. Paketler örtüşür, sayılar toplanmaz. Node/controller 8 passed (mock bridge), Rust 6 passed; TypeScript/release Nova.app build başarılı. Gerçek packaged Kali/Chrome kabulü mock değil. Checkpoint eşzamanlı 60 kaydı atomik INSERT SELECT ile doğrulandı.

GitGuardian: `4bbece9` fixture düzeltmesi gönderilmişti; gerçek olay dosya/satırı OAuth olmadan eşleşmedi. Olay KAPATILMIŞ DEĞİL; yeni OAuth verilmedi. Genel model planner, dinamik resmî kapsam edinimi, Burp data plane/dış kampanya ve taşınabilir Python runtime açık sınırlar.

Tek insan senaryosu: izole kopya → cihaz keşfinde soru/no execution → IP/onay/önce canlı Viewer/sonra terminal/aynı mesaj → owned program onayı/gözlem/rapor → kaynak-only/kayıtlı rapor → öneriyi onaylamadan kapat/aç → geçmiş/sonuç korunur, eski öneri yürütülemez. Sonraki iş: mevcut modelle sözleşme bağlı planner ve doğrulanabilir resmî kapsam edinimini genişletmek.
