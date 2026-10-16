# Rol düzeltmesi sonrası sınırlı deney — 16 Ekim 2026 Europe/Istanbul

Başlangıç f370775; üretim kodu/prompt/fixture/beklentiler değiştirilmedi.
Deney aracı tools/evaluate_diagnosis_87.py, 86 aracının yalnız ilk dört vaka ve
3B için daraltılmış ölçüm sürümüdür. Toplam400s (son yeni çağrı310s'den önce),
90s/çağrı, max4çağrı; output768/context4096/temperature0/keep_alive0. Mevcut
pressure!=1/free<20%/swap artışı>256MiB eşikleri aynıdır. Yeni build/test işi
algılanırsa kendi çağrısını durdurur; başka süreçleri sonlandırmaz.

- Başlangıç/son salt okunur süreç kontrollerinde Claude kaynaklı xcodebuild,
  iOS test runner veya başka build/test işi görülmedi. Kali uyandırılmadı.
  Başlangıç Ollama resident listesi boş, pressure1/NORMAL, free54%,
  swap3107.44MiB. Başlangıçta kullanıcı modeli olmadığı doğrulandı.
- İlk3B çağrısında pressure2/uyarı, free34%: **STOPPED_MEMORY_PRESSURE**.
  10.98s toplam;1çağrı başlatıldı,0yanıt tamamlandı. Diğer3vaka/7B çalışmadı.
  Swap sabit3107.44MiB; örneklenen Ollama RSS toplamı max2144816KiB
  (~2.05GiB), fiziksel bellek tepe ölçümü değil. Bellek baskısının yalnız
  modelden kaynaklandığı veya donanımın kesin yetersizliği iddia edilmez.
- Yalnız bu çağrının modeli stop/unload edildi. Cleanup resident=[];
  sonraki bağımsız /api/ps kontrolü de boş, pressure1/free50%. Daemon kaldı.
  Otomatik tekrar yok; başka kullanıcı süreçleri kapatılmadı.
- Sunucu /api/version=0.35.0; /api/tags qwen2.5:3b ve digest
  357c53fb659c5076de1d65ccb0b397446227b71a42be9d1603d46168015c9e4b
  bildirdi (model boyutu1929912432bayt). Bu envanter kimliğidir. Config adı
  da qwen2.5:3b; tamamlanmış generate yanıtı/model echo/digest teyidi yok.
- System ayrı taşıma kodu aynı kaldı. Gönderim öncesi harness ayrı system,
  research user JSON, istenen model/options için assertion içerir. Kesilen
  worker'ın wire_metadata kaydı dönmedi: gerçek tamamlanmış wire kanıtı yok.
  Ayrı system/user payload ve üretim review çağırıcısı mock transport ile
  2hedefli testte doğrulandı (2geçti/0başarısız/0atlandı,0.10s); modelden sonra.
  Mock sonucu model başarısı olarak sunulmaz.
- Teknik geçerlilik, token tüketimi, karar/hipotez ve gerekçe doğruluğu:
  **ölçülemedi**, 0/4 başarısızlık etiketi verilmedi. Önceki dört yanlış yanıt
  düzeltme öncesidir. Rol ayrımının yanlış okumaları giderdiği veya belirli
  3B hatalarının düzeltme sonrasında sürdüğü hakkında yeni kanıt yok.

Ölçüm: MODEL_EVALUATION_87.json. Model çalıştırma isteği karşılandı, yeterlilik
kabulü tamamlanmadı. Öncelik bellek koşullarının istikrarlı olması; 7B daha
büyük olduğu için şimdi yüklemek uygun değil. Ayrı7B karşılaştırması model
seçimi için ileride gerekli olabilir, fakat bu eksik3B koşusunun yerine
geçmez. Kullanıcının yeni yönlendirmesine kadar model deneyi tekrarlanmaz.
Önceki gerçek Browser sayaç kanıtı korundu; Browser/build/tam regresyon yok.
Kullanıcı DB/control/emergency/Burp, edit_assets/output korundu.
GitGuardian açık/doğrulanmamış.

