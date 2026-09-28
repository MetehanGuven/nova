# Nova devir notu — 2026-09-28

Depo: https://github.com/MetehanGuven/nova — PRIVATE, normal origin/main push; geçmiş yeniden yazılmadı. Kaynak/test/belgeler Git’te, runtime DB/control/Keychain/VM verisi ve bundle’lar dışarıda.

## Teslim ve kanıt

- `4d50b67`: eski dashboard session bağlamı görev yorumuna taşınmaz; başarılı IP görevinin dönen session Viewer’ı açılır, hata ayrıntısı korunur.
- `0ffe322`: authoritative SQLite v16 (29 uygulama tablosu / sqlite_sequence dahil 30). Proje → konuşma → mesaj → görev/session kalıcı. Migration additive/transactional; pre-v16 backup 0600. Offline geri dönüş v16 snapshot’ını korur (`docs/SQLITE_V16.md`). Eski önerilerde execution ID/token yok; yeniden yürütülemez.
- `415ed44`: ayrı owned program belgesi/hedef fixture; gerçek kaynak/provenance/hash, scope/izin/çelişki kontrolleri ve proje bazlı onay. Kaynak değişikliği veya global emergency yürütmeyi reddeder. Session politikası SQLite’dan yüklenir. Controlled Chrome/CDP → mevcut ExperimentRunner/gates → üç read-only gözlem → değerlendirme/yerel rapor → aynı sohbet mesajı. 200/403 gerçek yanıtlar, excluded yoluna istek yok, 0 doğrulanmış bulgu; 2xx tek başına zafiyet değildir.
- `5c0b40b`: AI readiness gerçek GET /api/tags + seçili model envanteri kullanır. Host’ta model unset, Ollama ulaşılamıyor; genel AI bağlı değil. Deterministic plan/AI advisor ayrı etiketlenir, model indirilmedi. Model önerileri mock structured/scope/gate testleriyle doğrulandı; canlı model üretimi doğrulanmadı.
- Son UI düzeltmesi: sohbet değişince eski session kontrolleri temizlenir; geç gelen snapshot yanlış projeye uygulanmaz. Program kartı terminal PID/exit metrikleri yerine tool/rapor gösterir.

## Paketli kabul

- İzole DB/control ile paketli sohbet → öneri/onay → gerçek Kali qterminal IP sonucu → otomatik Viewer ekranında aynı task/session ve çıktı GÖRÜLDÜ. Önceki API testi görsel kanıt yerine kullanılmadı.
- Aynı pakette yerel program araştırması sohbetten tamamlandı: 3 gerçek browser gözlemi, kaynaklı/kanıtlı rapor, 0 doğrulanmış bulgu.
- Uygulama ve ona ait backend PID’leri tamamen kapandı. Yeni paket aynı izole SQLite ile açıldı; 3 proje, 10 mesaj, 2 sonuç baseline ile birebir aynı. Onaylanmamış eski önerinin approve düğmesi yok; doğru projede IP/rapor geri geldi. Ayarlar AI DISABLED/unset gösterdi.
- Eski Task36 helper önceki aşama testinde opt-in olmadan bir kez istemeden sabit IP çalıştırdı; kendi terminalini temizledi, tarihsel Burp PID varsayımı başarısız oldu. Helper artık skip; production/görsel kabul yerine kullanılmaz.
- Etkilenen son regresyon: 607 passed / 3 live-opt-in skipped; 5 frontend mock/controller testi passed; cargo check ve Nova.app build başarılı. Ayrı live fixture paketi 5 passed (owned Chrome dahil). Kullanıcıya manuel IP testi yaptırılmadı.
- Doğrulanan bundle `/Applications/Nova.app` olarak güncellendi; önceki bundle `/Applications/Nova.app.previous-20260928` korundu. Paket hâlâ bu makinedeki repository/.venv’ye bağlı, taşınabilir Python runtime yok.

## Beklenmeyen GUI etkisi

UI aracının kapanan uygulamaya yeniden bağlanması ek Nova örneği açtı; varsayılan kullanıcı DB’sinde güvenli v16 migration/backup ve 3 boş başlangıç sohbeti oluştu. O DB’de görev/fixture testi yapılmadı, hiçbir kayıt/control temizlenmedi. Readonly backup karşılaştırmasında 23 eski tablo birebir aynı; yalnız schema_meta sürümü değişmiş. Ek örnek kapatıldı; esas kabul izole DB’de tamamlandı. Burp/supervisor/kullanıcı terminalleri durdurulmadı.

## GitGuardian

- Yerel/resmî GitHub `0ffe322`, `bugbounty_ai/tests/test_chat_history_40.py:21` adayı sadece izole redaksiyon fixture’ıdır; hizmet login kullanımına rastlanmadı. `4bbece9` sabit girdiyi runtime sentetik girdiye çevirdi; 5 hedefli test passed. Değer veya fingerprint raporlanmadı.
- Resmî GitGuardian panosu yeni GitHub OAuth yetkisi istiyor. Olayın gerçek dosya/satır metadata’sına erişilemedi; adayla tam olay eşleşmesi ve kapatma doğrulanmadı, olay kapatıldı denemez. E-posta takip bağlantıları kullanılmadı.

## Kalan gerçek sınırlar / tek insan kabul senaryosu

Genel AI için çalışan ve seçilmiş mevcut yerel model gerekir; büyük indirme kullanıcı kararıdır. Burp real data plane ve dış hedef kampanyaları bu teslimde doğrulanmadı/çalıştırılmadı. Sadece owned yerel program yürütülür; yeni genel görevler destekleniyor iddiası yok.

İnsan kabulü: Nova aç → proje/sohbette IP görevi/onay → Viewer sonucu → “Yerel program araştırması”/kaynak onayı → rapor → onaylanmamış başka öneri bırak → tamamen kapat/aç → proje/mesaj/sonuçlar korunmuş, eski öneri yürütme düğmesi yok. Bu senaryonun erişilebilir adımları otomatik uygulama kontrolüyle tamamlandı.
