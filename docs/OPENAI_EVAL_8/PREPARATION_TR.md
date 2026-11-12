# OpenAI sekiz vaka — hazırlık tamamlandı, canlı çağrı yapılmadı

6 Kasım 2026; başlangıç ve bitiş HEAD 1a89cd3. Kullanıcının önceden mevcut
research_report.py ve CODEX_HANDOFF.md değişiklikleri korundu. Üretim, UI,
paketleme, eski pilotlar ve gold dosyaları değiştirilmedi; commit/push yok.

Çalıştırılabilir paket: `tools/openai_eval_8/`; rehber `README_TR.md`.
Kanonik manifest kimliği:
`30724098a2ea6fb459e228e2a731280e9c181076ce8470313cc9c4aaa9734ac6`.
MANIFEST.json dosya SHA256:
`89393c765d764aac9b45d32454f8a19f03685a269cfab71c8c7c3689aa77ddce`.
FREEZE.json dosya SHA256:
`df952eb94d2d59b3094e616d07f6352bece90c70867fe2eae46aeda79510c99e`.
Bu kimlikler model çağrılarından önce oluşturuldu. Testler yalnız sahte
transport kullandı; gerçek API, model, hedef, GPU veya SSH çağrısı yapılmadı.

## İçerik ve sözleşme

8 yeni sentetik vaka; V01/V02 yalnız uygulanabilir izin bakımından,
V03/V07 yalnız tam kayıt dönüşünün false/unknown gözlemi bakımından karşıttır.
Diğer vakalar aynı kişinin iki profili, farklı nesneye ait ilişki, zaman dışı
izin, eşit otorite çatışması ve tam ek/önizleme ayrımını kapsar. Kanıt ID'leri
nötrdür; vaka ID'si istek metadata'sına dahi eklenmez. Girdiler, gerekçeli
beklentiler ve rubrik ayrı dosyalardadır. Gold guard çıktısından üretilmedi.
GOLD_AUDIT_TR.md çağrı öncesi Codex AI incelemesidir; insan uzman PENDING.

Ortak system, r2 E02/E04 genişletilmiş system'iyle byte-byte aynıdır;
J01'in daha kısa system sürümü olduğu açıkça kaydedildi. Yerel özgün şema
korunur, yalnız kanıt ID enum'u yeni gözlemlere bağlıdır. Wire şemadan
uniqueItems çıkarılması aynen r2'dir; yerelde tekrar eden ID reddedilir.
Joined satırlar yalnız açık kaynak bağlantılarını yeniden ifade eder;
V06'nın eksik bağı çıkarımla doldurulmaz. Gold/rubrik/geçmiş yanıt yoktur.

## Sınırlar ve maliyet

gpt-6.1-sol, medium, default tier; r2 ile aynı ayarlar, seed/temperature
eklenmedi. En fazla 8 ayrı token sayım isteği ve tam 8 planlı üretim çağrısı;
120s/istek, 16000 girdi/8192 düşünme dahil çıktı, no retry/fallback/resume.
Önce sekiz sayımın hepsi doğrulanır; sonra üretim için bütçe rezerve edilir.
Tamamlanmış anlam hatası diğer vakaları engellemez; teknik duruşta eksik
vakalar başarı sayılmaz. Dizin oluşturma kalıcı tek kullanımlık kilittir.

6 Kasım resmî model/cache fiyat dayanağı SETTINGS.json ve README'dedir.
En pahalı 30m input-write ve bütün çıktı rezerviyle toplam **$0,97536**;
$1 üretim token bütçesinde **$0,02464** pay. Gerçek sayım rezervi de ayrıca
sınanır. Bu fatura/vergi/kur veya hesap genelinde sağlayıcı limiti değildir.
Metadata istekleri ayrı kaydedilir; faturaları bağımsız doğrulanmış değildir.

## Yapılan hedefli kontroller

`python3 -B -m unittest tools.openai_eval_8.test_pilot -v`:
**21 test geçti** (1,408s; süre yalnız test çalışmasına aittir).

- Sekiz sayım ve sekiz bağımsız üretim isteği; aynı r2 payload ayarları.
- Karşıt çiftlerde yalnız belirleyici olgu; şema/system korunması, gold ayrımı.
- Açık link ve joined kaynak bütünlüğü; olmayan bağı tamamlamama.
- Teknik duruşlar: metadata/auth/kota, timeout, refusal, truncation, boş/geçersiz
  final, kimlik uyuşmazlığı; retry yok, kilitli dizinde yeniden gönderim yok.
- Yanlış etiket diğer bağımsız vakaları engellemiyor; anlam incelemesi PENDING.
- Bütçe/girdi aşımı, dosya tamperi, kanıt ID/karakter sınırı, yerel uniqueness.
- Hash zinciri ve saklanan istek/yanıt kanonik hash'leri; gizli değerin
  sahte yanıtla geri gelmesi halinde redaksiyon ve hash tutarlılığı.
- `check` modu canlı transport oluşturmaz; testlerde socket connect yasaklıdır.

Offline `check`: OFFLINE_PREPARED_NOT_RUN. Eski r2/pilot kayıtları ve
önceden değişmiş üretim dosyası dahil koruma listesindeki **25 dosya aynı**;
PRESERVED_HASHES.json bunu kaydeder. Yeniden kullanılan diğer r2/A100 kaynakları
manifest zinciriyle ayrıca doğrulandı. Eski testler gerekçesiz tekrarlanmadı.

## Sonraki adım ve sınır

README'deki tek komut anahtarı gizli terminal girişinden yalnız süreç ortamına
alır. Sonuç yolu `docs/OPENAI_EVAL_8/live-01`; hazırlıkta oluşturulmadı.
Anahtar ve güncel hesap/model erişimi bu tur sınanmadı. İnsan incelemesi PENDING.
Başka teknik hazırlık engeli bulunmadı; bu rapor canlı koşunun sonucu değildir.

Tam başarı ancak sekiz vakanın tamamında teknik/etiket ve ayrı gerekçe, atıf,
ek bilgi incelemesi geçerse verilebilir. Kod etiketler doğru olsa dahi otomatik
tam başarı ilan etmez. Sonuç yalnız bu geliştirme setine aittir; eski r2,
GPT-OSS 7/9 veya App1 1/4 ile birleştirilmez. Üretim entegrasyonu yapılmadı.
