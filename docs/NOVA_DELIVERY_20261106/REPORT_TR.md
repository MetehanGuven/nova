# Nova.app teslim doğrulaması — 6 Kasım 2026

Yeni paket `src-tauri/target/release/bundle/macos/Nova.app`.
Kaynak HEAD `1a89cd35c8eadc8be19bfd1cf5585c085e854c40`; kullanıcının atomik
rapor düzeltmesi çalışma ağacından pakete alındı. Build 94 saniyede exit 0 verdi.

## Kök neden ve dar düzeltme

5 Kasım kaydı `/private/tmp/nova-delivery-20261105-rp81qx7k/build.log` mevcut.
Hata `cargo metadata` için executable bulunamamasıydı. Mevcut süreç PATH'inde
`/Users/metehanguven/.cargo/bin` yoktu. Aynı çalışma dizininde düzeltilmemiş
PATH ile FileNotFoundError/errno 2 yeniden üretildi. Yalnız build sürecinin PATH'ine
bu dizin eklenince `cargo metadata --offline --locked --no-deps --format-version 1`
başarılı oldu. Cargo/rustc symlink'leri rustup'a sağlam biçimde çözülüyordu.
Kurulu stable aarch64 toolchain, cargo/rustc 1.98.1 kullanıldı. Kurulum, yükseltme
ve global shell değişikliği yapılmadı. Normal `npm run build` yolu kullanıldı,
Cargo ağ erişimi offline tutuldu.

## Sonuçlar

| Kontrol | Sonuç | Kayıt |
|---|---|---|
| Engine + TypeScript + Rust + bundle | Tamamlandı, exit 0 | BUILD_RESULT.json, build.log |
| Gömülü atomik rapor düzeltmesi | Kaynaktan derlenen code object ile paketten okunan modül eşit | ATOMIC_REPORT.json |
| Bundle imzası | İlk linker imzası başarısızdı; yeni paket ve kabul kopyası ad-hoc imzalandı, deep/strict doğrulama exit 0 | SIGNATURES.json |
| İzole gömülü engine | Repo erişimi engelli, sağlık HTTP 200, ayrı DB yaratıldı; yardımcı kendi engine sürecini kapattı | ENGINE_HEALTH.log |
| Native GUI açılışı | Ayrı NovaAcceptance.app penceresinde READY ve Engine Connection Connected görüldü | ISOLATED_OPEN.json |
| Paket envanteri | 73 dosya/symlink kaydı | APP_FILES.json |
| Kullanıcı kaynak değişiklikleri ve kurulu uygulama | Korundu, aşağıdaki ara değişim geri yüklendi | PROTECTION.json |

Yerel ad-hoc imza doğrulandı. Apple notarization veya Developer ID dağıtım
doğrulaması yapılmadı. DMG normal build sırasında, son ad-hoc imzalama öncesinde
oluştu; bu teslim doğrulaması son imzalı .app içindir.

## Koruma sırasında saptanan ara değişim

Kurulu uygulamanın iki motor kaynağı build sırasında başlangıç hash'inden
farklılaştı. Başlangıç inode/link sayıları kaydedilmediği için nedeni kesin
belirlenemedi. Yedekteki özgün dosyaların hash'leri başlangıç kaydıyla doğrulandı
ve yalnız bu iki dosya atomik olarak geri yüklendi. Son kurulu paket envanteri
başlangıçla birebir aynı. Ara fark ve geri yükleme INSTALLED_RESTORATION.json'da.
Eski build ayrıca LOCATION.txt ile gösterilen çalışma dizininde korunuyor.

İzole kabul profili nova-acceptance-oznoyqhi altında. Veritabanında experiments,
chat_tasks ve model_calls sayıları 0. Native kabul penceresi açık bırakıldı.
Gerçek kullanıcı veritabanıyla açılış yapılmadı. Önceki 12 rapor testi ilgili
kaynak değişmediği için tekrarlanmadı. Model/API, GPU, Browser/Kali görevi ve
commit/push bu teslim çalışmasının parçası olmadı.
