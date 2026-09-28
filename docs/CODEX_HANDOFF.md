# Nova devir notu — 2026-09-28

Kaynak: [MetehanGuven/nova](https://github.com/MetehanGuven/nova), PRIVATE. Çalışma verileri, kimlik bilgileri ve derleme ürünleri Git dışındadır.

## Doğrulanan durum

- Önceki izole üretim HTTP/Kali testi sabit `system.network_summary` görevini gerçek qterminal'de çalıştırdı; approval/clearance/job/observation ilişkileri doğrulandı. Bu, paketli görsel kabul değildir.
- Aşama 1 (`4d50b67`): sohbet eski dashboard oturumuna bağlanmaz; IP sonucu döndüğünde o oturumun Viewer'ı otomatik açılır. Geçmiş sonuç düğmeleri kendi oturumunu kullanır; hata ayrıntısı korunur. TypeScript build ve 2 mock frontend/bridge testi geçti.
- Aşama 2: SQLite v16; 29 uygulama tablosu (sqlite_sequence dahil 30). Proje → konuşma → mesaj → görev/oturum ilişkileri kalıcıdır. Üretim backend süreci kapanıp yeniden açılan izole HTTP testi gerçek mesaj/sonuç verisini geri yükledi. localStorage placeholder arşivi artık geçmiş kaynağı değildir.
- Geçmiş önerileri execution ID/onay/viewer sırrı içermez, düğmeleri pasiftir. Server registry'de bulunmayan öneri geçerli RUNNING oturumla da yürütülemez. Mesaj ve sonuçlarda bilinen credential biçimleri redakte edilir.

## Migration ve testler

- Additive, transactional v16 migration önce SQLite backup API ile 0600 izinli `DB_PATH.pre-v16.bak` alır; eski oturumlar/control dosyaları korunur. Offline geri dönüş aracı v16 snapshot'ını ayrıca korur: `docs/SQLITE_V16.md`.
- Aşama 2: chat/task paketleri 46 passed, 1 skipped; 13 hedefli şema testi; 3 frontend testi; TypeScript build ve cargo check geçti. DB/control disposable'dır.
- Eski Task36 canlı helper opt-in olmadan çalışıyordu: paket testinde istemeden çağrıldı, sabit IP komutunu tamamlayıp kendi terminalini temizledi; tarihsel Burp PID varsayımı başarısız oldu. Bu helper artık varsayılan testlerden skip edilir; görsel/üretim kabul yerine kullanılmaz.

## Açık işler / sonraki adım

- Yeni pakette sohbet → onay → gerçek qterminal → Viewer görüntüsü ve uygulama/backend tam kapanıp açılma görsel olarak doğrulanmalı.
- Aşama 3: sohbet “Yerel program araştırması” ayrı proje + program dokümanı/hedef fixture açar. Gerçek kaynak SHA256/provenance ile kapsam/izin çıkarılır; eksik/çelişkili yetki, kaynak değişikliği, yanlış proje, global emergency fail closed. Politika yalnız projeye bağlı; worker session politikasını SQLite’dan yükler.
- Gerçek owned Chrome/CDP → ExperimentRunner/gates → üç bounded observe.response → canonical görev sonucu/yerel rapor. Out-of-scope fixture yoluna istek yok; 200/403 gerçek yanıtlar, 0 doğrulanmış bulgu. UI RUNNING durumunu tamamlanmış gibi göstermez; aynı mesajdan durable status takip edilir. Interrupt/restart eski görevi yürütmez.
- Aşama 3 testleri: 5 gerçek fixture HTTP testi (1 gerçek owned Chrome dahil), 227 ilgili task/program/worker/browser regresyonu passed + 1 historical helper skip; 4 mock frontend testi; TS build/cargo check. Paketli görsel kabul hâlâ açık.
- Aşama 4: gerçek host kontrolünde NOVA_OLLAMA_MODEL unset ve loopback Ollama ulaşılamıyor. Genel AI bağlı değil; task planı her zaman deterministic etiketlidir, araştırma advisor readiness ayrı gösterilir. Model indirilmedi. GET /api/tags ve seçili model envanteri doğrulanır; ayar ekranı sabit model varsaymaz. Yapılandırılmış model proposal/scope/gate yolları mock testlerle doğrulandı, canlı model üretimi doğrulanmadı.
- AI testleri: 9 yeni readiness/context testi; provider/brain 51 passed, 1 canlı model skip; adaptive/typed 62 passed; diğer 4 ilgili AI paketi 235 passed. Resmî Ollama sözleşmesi: https://docs.ollama.com/api/tags.
- Paket hâlâ build makinesindeki repository/Python yoluna bağlı; taşınabilir runtime paketlenmiyor.

## GitGuardian incelemesi

- `0ffe322`, `bugbounty_ai/tests/test_chat_history_40.py:21`: yerel/GitHub blob eşleşir; aday yalnız disposable redaksiyon/migration test verisidir, hizmet kimlik doğrulamasında kullanılmaz. Sabit girdi runtime üretilen sentetik girdiye çevrildi; değer/fingerprint kaydedilmedi.
- Resmî GitGuardian panosu mevcut oturumla erişilemiyor; yeni GitHub OAuth yetkisi istiyor. Olay metadata eşleşmesi ve kapatma doğrulanmadı; olay kapatıldı denemez. Geçmiş yeniden yazılmadı.
