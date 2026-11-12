# Runpod silme engeli — 18 Ekim 2026 kontrolü

Önceki `--terminate-after 90m` önerisi güncel kaynaklarla geçersizdir.
Runpod CLI v2.12.0 değişikliği bu iki zamanlama bayrağını kaldırdı. Sağlayıcının
#330 kaydı backend'in deadline'ı uygulamadığını, alanın geri okunamadığını ve
REST v2'de bulunmadığını açıklıyor. #331 geri getirme önerisi kapalı/merge edilmemiş.
Güncel CLI create yardımında da bayrak yok. Bu yüzden 90 dakikalık sağlayıcı
silme garantisi bugün kurulmuş/doğrulanmış sayılamaz; otomatik silmeli live mod bloke edilmiştir.

Resmî kaynaklar:
- https://github.com/runpod/runpodctl/pull/330
- https://github.com/runpod/runpodctl/pull/331
- https://docs.runpod.io/runpodctl/reference/runpodctl-pod
- https://docs.runpod.io/api-reference/pods/POST/pods
- https://docs.runpod.io/api-reference/pods/GET/pods/podId
- https://docs.runpod.io/api-reference/pods/DELETE/pods/podId

## Gelecekte gerçek kontrol nasıl yapılmalı?

Kiralama onayı verilirse önce kullanılan CLI sürümü ve `pod create --help`
çıktısı incelenmeli. Bir bayrağın kabulü veya CLI'ın yazdırdığı tarih kanıt
sayılmaz. Backend'in deadline'ı kalıcı olarak geri döndürmesi, Pod kimliğiyle
90 dakika sınırının bağlanması ve güncel resmî enforcement belgesi gerekir.
Bugün bu kontrol karşılanmıyor. Sırf eski bayrağı kullanmak için sürüm düşürülmez.

Mevcut gerçek silme işlemleri `runpodctl pod delete POD_ID` veya
`DELETE https://rest.runpod.io/v1/pods/POD_ID` şeklindedir. Çağrı sonrası GET ile
Pod'un yokluğu (404), ardından liste ve billing kontrol edilmelidir. 401/403,
HTTP timeout veya CLI exit code tek başına silinme kanıtı değildir.
Bu işlemler bu hazırlık sırasında çağrılmadı.

Alternatif ancak ayrıca onaylanıp hazırlanırsa: Mac/SSH/Codex/Pod'dan bağımsız,
kesintisiz bir denetleyiciye mutlak creation+90dk silme görevi atanması. Görev
kimliği, UTC deadline ve kalıcı durum geri okunmalı; denetleyici doğrudan
sağlayıcı DELETE isteğini ve silinme doğrulamasını yapmalı. Bu sağlayıcı TTL
özelliği değildir ve sağlayıcı/API kesintisinde kesin maliyet garantisi vermez.
Bu pakette böyle hesap, scheduler veya credential kurulmadı.

Pod içinde `sleep`, `timeout`, systemd veya worker'ın çıkması GPU kirasını
bitirmez. Yalnız Mac'teki sleep de Mac kapanınca çalışmaz. Bakiye tüketmek,
uyarı e-postası veya auto-pay kapatmak 90 dakikalık sınırın yerine geçmez.

## Veri aktarımı ve deadline

Silme saati sonuç aktarımının başarısına bağlı olarak uzatılmamalı. Çalıştırma
bütçesi30dk, Pod toplam ömrü90dk; en az son15dk sonuç toplama ve doğrulamaya
ayrılmalı. Kurulum uzayıp bu pay kalmazsa çağrı başlatılmamalı.
RESULTS.tar.gz her aşama kapanışında atomik yenilenir; işçi inceleme beklemeden çıkar. Mac'te
collect.py yalnız bu arşivi alır, iç dosya SHA256'larını doğrular, RECEIVED.json
üretir ve sonra receipt'i geri gönderir. SCP başarılı olması tek başına yeterli
sayılmaz. Bağlantı koparsa işçi sonuçları yerelde tutar; yeni çağrıya onaysız
geçmez. Eksik aktarım daha sonra yeniden denenebilir, model çağrısı tekrarlanmaz.
Deadline'a kadar doğrulanmış Mac kopyası yoksa sonuç VERİ AKTARILAMADI olarak
kalır; ephemeral kayıtlar silmede kaybolabilir. Harcamayı korumak için silme
ertelenmez. Network volume eklemek farklı depolama/bütçe onayı gerektirir.

Aşama checkpoint'i Mac'te doğrulandıktan sonra GPU silinip anlam incelemesi
çevrimdışı yapılabilir. Bir sonraki kiralama yalnız onaylı checkpoint'ten başlar;
tamamlanan çağrı yeniden gönderilmez. Bu hazırlık silme otomasyonu kurmaz:
gerçek silme için operatörün Runpod kimliği/yetkisi, çalışan CLI/API ve ağ gerekir.
Bağlantı kesilmesinden bağımsız90dk sonlandırma için ayrıca doğrulanmış dış
zamanlayıcı gerekir; bu bağımlılık karşılanmadan otomatik silmeli live mod kapalıdır. Kapanmış
işçi veya boş resident liste Pod'un silindiğini/ücretin durduğunu kanıtlamaz.

## Ayrı gözetimli istisna: SUPERVISED_MANUAL

Kullanıcı ilk denemede bilgisayar başında kalmayı ve elle sonlandırmayı açıkça
kabul etti. Bu, yukarıdaki sağlayıcı TTL engelini çözmez veya live modunu açmaz.
SUPERVISED_MANUAL tek çağrı/aşama, Pod oluşturma+90dk yerel gönderim engeli ve
çıktı→Mac hash doğrulama→elle DELETE/Terminate akışı sağlar. Otomatik silme,
silinmiş Pod veya durmuş ücret kaydı üretmez. CLI/API yetki/ağ gerektirir;
panel yedeği de Runpod hesabına erişim gerektirir. Bilgisayar/bağlantı kesilirse
ücret devam edebilir; bu mod gözetimsiz çalıştırılmamalıdır. README_TR.md
komutları ve Deploy öncesi fiyat ekranı kontrolünü içerir. Hiçbir sağlayıcı
çağrısı veya credential bu hazırlıkta kullanılmadı.
