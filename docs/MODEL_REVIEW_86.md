# Sabit deneyin ikinci denemesi — 16 Ekim 2026 Europe/Istanbul

Başlangıç c372376; kod, veri, prompt, ayarlar ve ölçütler değiştirilmedi.
Ham ölçüm: `MODEL_EVALUATION_86_ATTEMPT_2.json`. Önceki
`MODEL_EVALUATION_86.json` ön kontrol kaydı tarihsel olarak korunur.

- Deney başlangıcı pressure=1/NORMAL, free=%47, swap=3455.75 MiB.
  İlk qwen2.5:3b çağrısı sırasında pressure=2/uyarı ve free=%29 oldu;
  `STOPPED_MEMORY_PRESSURE` ile 5.34 saniyede durdu. 1 çağrı başlatıldı,
  0 yanıt tamamlandı; 7B denenmedi. Hedef isteği=0.
- Örneklenmiş Ollama süreç RSS toplamı en fazla 2137424 KiB (~2.04 GiB);
  bu fiziksel tepe bellek değildir. Swap örneklerde artmadı (3439.75 MiB'ye
  indi). Duruş nedeni bellek baskısıydı; timeout veya şema hatası değildi.
- Bitiş nedeni, token tüketimi, teknik yanıt geçerliliği ve karar/gerekçe
  doğruluğu ölçülemedi. 0 tamamlanan yanıtı 0/6 model başarısı diye yorumlama.
  Veri sunumunun doğruluğu iyileştirdiğine dair yeni sonuç yok.
- Deney kendi çağrısını durdurdu ve model unload sonucunu boş resident listesiyle
  doğruladı. 12:12:43 +03 kontrolünde de resident liste boş; pressure=1,
  free=%46, swap=3203.44 MiB. Global Ollama ayarı/model dosyaları değiştirilmedi.
- Salt okunur süreç incelemesinde Xcode/iOS simulator, tarayıcı ve Codex
  süreçleri görüldü. Tekil süreçlere bellek baskısının nedeni atfedilemez.
  Aktif xcodebuild ve iOS test süreci nedeniyle ayrı Browser kabulü bu devamda
  başlatılmadı; test sayısı/gerçek alıcı sayacı sonucu yok. Bu, pytest skip
  sonucu değil, eşzamanlı yükten kaçınan NOT_RUN kararıdır.
- Yeni test, build/paket, Kali veya dış hedef çalıştırılmadı; kullanıcı süreçleri,
  DB/control/emergency/Burp ve edit_assets/output korunur. GitGuardian açık.

Karar: Bu koşu model yeterliliği hakkında karar vermeye yetmez. Güvenli duruş
başarılı olsa da model veya Browser kabulü başarılı değildir. Sonraki adım,
başka build/test yükü yokken ayrı Browser kabulü; model karşılaştırması ise
kaynak koşulları uygun olduğunda aynı sabit deneyle açık kalır. Bu tur otomatik
retry, daha fazla prompt ayarı veya araştırma yetkisi genişlemesi yapılmadı.

# Sınırlı matris deneyi — 16 Ekim 2026 Europe/Istanbul

## Karar

**Yeni model yeterlilik sonucu yok.** macOS bellek baskısı2(uyarı) nedeniyle
ön kontrolde duruldu;3B/7B için0çağrı,0model yükleme,0hedef isteği.
Mevcut modellerle otonom planlayıcı geliştirme ilerletilmedi. Önceki85setindeki
3B0/6 ve7B1/6 yeni matris sonucu değildir. Yeni sonuç olmadan model değiştirme
veya görev sözleşmesinin artık yeterli olduğu kararı verilemez.

Sonraki tek adım: bellek normal olduğunda **aynı sabit deneyi** bir kez çalıştırmak;
yeni prompt ayarlamak, model indirmek veya canlı yetki açmak değil. İki model bu
sözleşmede de yeterli değilse bu modellerle otonom planlayıcı çalışması durmalı.

## Sabit görev ve veri

`account_review.access_matrix`, mevcut redakte gözlemleri dönüştürür:
A/B ve B-tekrar kimlik doğrulaması/kimlik ilişkisi; HTTP sonucu, kesilme/redirect
bayrakları; gözlenen nesne sahibi; A ile aynı/farklı/bilinmeyen kayıt; uygulama
private alanı; kaynak/revizyon/konum bağlı erişim kuralı ve eksikler.
Null farklı veya false değildir. Operatör beyanı verified_policy'ye yükselmez.
Ham kayıt, credential ve digest değerleri taşınmaz. Sahiplik/kural yoksa unknown.
STOP bu dar hipotezi bitirir, bütün programı değil; POSSIBLE bulgu doğrulaması
değildir. Farklı B kaydı A kaydının açığa çıkması diye yorumlanmaz.

Geliştirme85seti korunur. Yeni86seti: aynı A kaydının B'ye verilmesi şüphesi;
401ile ret; private alanı true iken açık B paylaşım izni; yalnız operatör beyanı;
B'ye kendi farklı kaydının verilmesi; B kimliği doğrulanmamış öğrenme.
Beklentiler ve gerekçenin taşıması gereken gerçekler çağrıdan önce yazıldı.
`model_matrix_86.json` SHA256:
`cdd081e5db95a4db60e0ed730e30a5b0bb21b1f5072192baff0953f65977f4cb`.
Expected/id/rubric alanları model mesajına girmez. Sadece JSON veya kanıt-ID
geçerliliği başarı sayılmaz. Bir modelin bu dar danışmanlık için aday sayılması:
6/6karar+hipotez, gerekli yerde açıklama isteme ve her gerekçenin girdideki
kuralla/gözlemle tutarlı olması; yeterli veri varken çekimser kalmaması gerekir.
Bu küçük seti geçmek dahi genel araştırma yeterliliği değildir.

Deterministik85karşılaştırma aynı anlamsal girdide6/6; bu yerel kuralın yeni
politika üretme veya CONFIRMED yetkisi yoktur. Matris daha kısa ve doğrudan;
karakter ölçümleri `MODEL_EVALUATION_86.json` içindedir. Anlam koruma unit
kontrolleri geçti. Token tüketimi/karar doğruluğu iyileşmesi ölçülmedi.

## Donanım, bütçe ve güvenli durma

Salt okunur ön kontrol:16GiB RAM,8mantıksal CPU; Ollama resident listesi boş.
Gerçek deneme ön kontrolü:pressure2,free37%,swap_used3502.69MiB;
Ollama daemon RSS4128KiB. Bunlar model tepe belleği değildir. Var olan bellek
baskısının sebebi ve donanımın model için yetersiz olduğu kanıtlanmadı.
Kullanıcı süreçleri durdurulmadı; Kali uyandırılmadı.

Araç `tools/evaluate_matrix_86.py`:12çağrı azami,90s/çağrı,1100s toplam başlatma
bütçesi;768çıktı token,4096context; aynı koşullar,temperature0, otomatik retry yok.
Başlangıçta resident model varsa onu kapatmadan durur. Pressure!=1,free<20% veya
swap artışı>256MiB durdurur;2s aralıkla ölçer (OS komut süresi eklenebilir).
Aktif çağrı own subprocess olduğundan güvenlik duruşunda yalnız o istemci kapanır;
sonrasında yalnız bu çağrının yüklediği model unload edilir. `keep_alive=0` ve
`num_ctx` isteğe özeldir; Ollama global ayarı değişmez. Model dosyası silinmez.
Cleanup doğrulanamazsa sonraki çağrı yok. Bellek ölçümü OS baskısı ve process RSS
proxy'sidir; birleşik bellekte gerçek fiziksel toplam veya enerji ölçümü değildir.
Bu tur yükleme olmadığı için cleanup gerektiren değişiklik yok.

Sonraki karşılaştırma için gereksinim: aynı kaynaklı6durum/şema/gerekçe rubriği,
normal bellek baskısı ve tek model çalışması. Mevcut3B/7B'nin kurulu olması yeterli;
yeni donanım veya daha büyük model gerektiği sonucu çıkarılmadı. Ücretli API
maliyeti0; elektrik/enerji ve yeni model performansı ölçülmedi. Yeni model
karşılaştırması gerekirse önce bu görev ve bellek/süre ölçütleriyle bütçe seçilmeli.

## Browser/runner uyumluluğu — ayrı kanıt

Üretim worker ve hesap yolu bridge.control_token'ı transport'a bellekte geçiriyor.
Eski standalone smoke aracı token aktarmıyordu; artık güvenli ortam girdisiyle
aktarır, yoksa DB/araştırma başlamadan NOT RUN döner; token yazdırmaz.
Bridge'de unsupported action en sonda ValueError olup Chrome'u kapatabiliyordu;
action allowlist denetimi bağlama/yürütmeden önce BrowserSecurityError verir.
Geçersiz action'ın Chrome/CDP durumuna dokunmadığı unit testte doğrulandı.

`test_browser_compatibility_86.py` tek owned localhost Chrome ile şunları ölçer:
yok/yanlış token403; geçersiz action403 ve süreç sağlıklı; runner hedef/politika
uyuşmazlığı alıcı0; geçerli üretim transport/runner çağrısı alıcı1. İzoleDB/control
ve owned süreçler; Kali yok. **Bu tur test bellek uyarısında atlandı.** Bu nedenle
bu alıcı sayıları beklentidir, ölçülmüş gerçek Chrome sonuçları değildir.

- Etkilenen testler176geçti/0başarısız; `/tmp/nova-86-affected.log`.
- Son kimlik-HTTP alanı ekinden sonra matris/provider13+7altküme20geçti;
  önceki koşuyla örtüşür, toplanmaz.
- Gerçek Browser kabulü1atlandı(memory pressure),0çalıştı;
  `/tmp/nova-86-browser.log`. Model ön kontrolü: `/tmp/nova-86-model-results.json`.
- Yeni build, paket, tam suite, dış hedef veya Kali kabulü yok.
- GitGuardian açık/doğrulanmamış; kullanıcı DB/control/emergency/Burp,
  edit_assets/output ve kurulu paket korunur.
