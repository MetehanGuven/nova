# Kali Browser — ilk gönderim sınırı

Bu aşama bir araştırma kampanyası veya hesap karşılaştırması değildir. Yeni
`KaliBrowserTransport` yalnız tek anonim `observe.response` GET teslimini sınar.
Sohbetin Kali Browser hesabı isteği yürütülmez; Mac/Burp fallback yoktur.

- Mac motoru yönetim, Gates 0–6, onay, politika/kaynak ve bütçeyi tutar.
- Kali supervisor yalnız pinned `nova-browser-client`, ortak `cdp_client.py`,
  zarf ve yetki istemcisini doğruladıktan sonra owned worker başlatır.
- Mevcut Burp taşımasının sadece job/bootstrap/iptal/imzalı-makbuz yaşam döngüsü
  kullanılır. Browser Burp listener'ına bağlanmaz; onun ayarlarına dokunmaz.
- `browser_controlled` araç kimliği, tek bacak, GET, boş header listesi ve tek
  açık `http://127.0.0.1:<yüksek-port>` hedefi zorunludur. 8080 reddedilir.
  Bu adres **Kali** loopback'idir; Mac localhost hedefi değildir.
- Fresh Chromium profili; sandbox etkin, JavaScript/cache kapalı, cookies boş.
  CDP Fetch tüm sayfa isteklerini gönderimden önce durdurur. Yalnız tam bağlı
  ana belge tek kez izin isteyebilir. Redirect, iframe/alt kaynak ve tekrar
  reddedilir. Yeni profile ait Chrome process'i dışında süreç yönetilmez.
- TLS pin + job HMAC + boot/PID/start-time aktivasyonu mevcut canlı yetki
  protokolüdür. Host güncel denetimi ve kalıcı tek tüketim/bütçe transaction'ını
  yapar. Guest 500 ms tazelik ve cancel latch kontrolünden sonra CDP'ye devreder.
  Kanal/hata/belirsizlik => fail closed; otomatik retry yok.
- İzin tüketimi, CDP devri ve ilk bayt atomik değildir. CDP devrinden itibaren
  sonuç UNKNOWN olabilir; STOP geçmiş gönderimi geri almaz. İmzalı HTTP durum
  makbuzu bile güvenlik bulgusu değildir. Yanıt gövdesi döndürülmez.

Browser bootstrap dosyaları özel, sınırlı tek aktarımda yayınlanır; beş pinned
artifact'ın gerçek baytları tek snapshot ile host'a alınıp orada hash'lenir.
Bu optimizasyon envelope süresini veya 500 ms izin penceresini uzatmaz. Mac ve
mevcut Burp yürütme semantiği korunur.

## Açık bağımlılıklar

Kali hesabı başına kimlik/oturum teslimi, digest redaksiyonu, sekiz bacağın
kanıt/profil makbuzları ve FindingGate bağları henüz uygulanmadı. Ortak Viewer
başlatma/liveness sözleşmesi ve Browser adapter/tool registry kampanya kaydı da
bu primitive'e bağlı değil. Bu nedenle sohbet kampanyası **kapalıdır**; Mac'teki
hesap karşılaştırması Kali'de çalışmış gibi raporlanamaz.

Testler: `test_kali_browser_74.py`; host Chrome için `NOVA_TEST_OWNED_BROWSER=1`,
gerçek Kali için ayrıca `NOVA_TEST_REAL_GUEST_BROWSER=1`. İkisi farklı kanıttır.
Tüm gerçek hedefler owned loopback; hiçbir dış hedef taranmaz.

## Hesap yolu devamı

V2/KALI hesap yolu uygulandı; güncel kabul/engeller `CODEX_HANDOFF.md` başındadır.
Aynı supervisor/TLS/live-permit sınırı, her bacak için ayrı immutable experiment,
job, hesap/profil/sözleşmeye bağlı request ID ve tek-gönderim bütçesi kullanılır.
Envelope hash tek başına yetki değildir. GUI tıklaması iddiası yoktur. Yeni paketli
kabul yapılmadan eski anonim GET veya API başarısı paketli kabul sayılmaz.

## Görüntüleme ve paket kaynakları

Hesap kampanyasında açık `HEADLESS_RESEARCH_V1` onayı Viewer'dan bağımsızdır;
VM/worker kimliği, güncel kaynak/politika/onay, bütçe ve live permit zorunludur.
Son guest dosyalarının hash'leri paket içindeki kaynak baytlarından hesaplanır.
`build_engine.py` gerekli guest Python kaynaklarını veri dosyası olarak ekler
ve derleme sonunda birebir eşleşmeyi doğrular. Modül bytecode'unun bulunması,
supervisor'ın Kali'ye aktaracağı kaynak dosyasının bulunduğu anlamına gelmez.
