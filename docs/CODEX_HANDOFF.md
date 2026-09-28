# Nova devir notu — 2026-09-28

Kaynak deposu: [MetehanGuven/nova](https://github.com/MetehanGuven/nova) (PRIVATE). İlk kaynak snapshot'ı yalnızca kod, test ve belgeleri kapsar; çalışma verileri ve derleme ürünleri Git dışında kalır.

## Doğrulanan durum

- Önceki turda izole DB/kontrol diziniyle üretim HTTP task API'sinden gerçek Kali `system.network_summary` çalıştı: `qterminal`, `/bin/ip -brief address`, `lo`/`eth0`, `COMPLETED` ve ilişkili approval/clearance/job/observation kimlikleri. Bu turda canlı IP görevi tekrarlanmadı.
- Yeni `Nova.app` derlendi. İzole DB ile açılan paket penceresinde `LOCAL / READY`, sohbet ve proje/geçmiş sol paneli görüldü. Paketli sohbetten görev gönderimi ve Viewer'da gerçek terminal görüntüsü görsel olarak doğrulanmadı.
- `scratch/codex_live_ip_probe.py` geçici deneme betiğiydi; kaldırıldı. Bu kopya önce Git metadata'sı olmadan gelmişti; komşu `log-analyzer/.git` ayrı proje. Bu turda proje kökünde yeni Git deposu başlatıldı.

## Değişiklikler

- `src/app.ts`: Kali IP görevi eski `lab:local` snapshot oturumunu göndermez; Viewer önce görev sonucunun oturumunu kullanır. Sohbet durumu proje/konuşma bazında saklanır.
- `src/chat_history.ts`, `src/ui/views.ts`, `src/styles.css`, `src/types.ts`: proje listesi ve sol panel; yeniden yüklenen önerinin onayı pasif. GitHub hazırlığında webview localStorage arşivi güvenli meta veri ve genel yer tutucu metinle sınırlandı; ham görev metni, sonuç, approval kimliği veya kimlik bilgileri kalıcı tutulmaz. Viewer hazır olmadan `VERIFIED` etiketi gösterilmez.
- `src/api/tauri_bridge.ts`: bridge hata ayrıntıları genel hataya dönüştürülmez.
- `bugbounty_ai/app/task_service.py`: kayıtlı öneride `PROPOSED` durumu, görev metni ve capability bağlaması yürütmeden önce doğrulanır. Oturumsuz IP yürütmesi artık kayıtlı sunucu önerisi gerektirir; eski duraklatılmış/durdurulmuş oturum kontrolleri önceliğini korur. İlgili HTTP testleri güncellendi/eklendi.

## Testler ve açık engel

- Bütünleşik teslim aşaması 1: sohbet yorumuna eski dashboard oturumu taşınmaz; başarılı IP sonucunun oturumu için Viewer otomatik açılır. Eski sonuç düğmeleri kendi oturumunu açar; Viewer hatası korunur. `npm run build:ts` ve `node --test tests/chat_flow.mjs` (2 mock frontend/bridge testi) geçti. Önceki HTTP/Kali denemesi tekrarlanmadı; yeni paketli görsel kabul henüz yapılmadı.

- Önceki tur: 4 seçilmiş HTTP testi ve gerçek Kali API denemesi geçti. Bu tur: öneri güvenliği için toplam 8 hedefli HTTP testi, TypeScript build, `cargo check`, sohbet arşivi yeniden yükleme kontrolü ve `Nova.app` release derlemesi geçti. HTTP başarı testleri guest runner'ı mock'lar.
- Bu tur: kaynak ağacı için `.gitignore` ve güvenli ilk commit hazırlığı yapıldı; `test_16_redaction_applied_to_graph_context` ve `npm run build:ts` geçti. Canlı Kali testi ve Tauri derlemesi tekrarlanmadı.
- Sonraki gerçek engel: son pakette sohbet → onay → Viewer görüntüsünde gerçek qterminal zinciri görsel olarak doğrulanmalı. Dağıtılabilir paket ayrıca derleme makinesindeki repository/Python yoluna bağlı (`src-tauri/src/backend.rs`); başka makinede çalışacak runtime henüz paketlenmiyor. Sohbet geçmişi Nova DB'sinde değildir; mevcut localStorage arşivi yalnızca güvenli meta veri tutar.
