# Araştırma hazırlığı — 2026-10-11

Bu tablo dış programlarda aktif test yetkisi veya genel zafiyet tarama iddiası değildir.
Aktif kabul yalnız operatörün sahip olduğu loopback hesap/nesne sözleşmesidir.
Kalıcı gereksinim ve bağımlılık tablosu: `PRODUCT_REQUIREMENTS.md`. Bu turdaki
hesap importu ve belge hata ayrımı henüz yeni native paket kabulü değildir.

| Gereksinim | Mevcut uygulama | Kanıt ve kalan sınır |
|---|---|---|
| Resmî kapsam ve güncellik | Mevcut acquisition/bundle/extractor; URL, zaman, hash, metin konumu ve bağlantı ilişkisi. Desteklenen açık alt-alan prose ifadesi ve istisna listeleri; nav/footer kapsam sayılmaz. | GitHub bounty ana sayfa/scope/targets/rules salt okunur edinildi. 8 alt-alan ifadesi ve 24 istisna belge gözlemidir; bütün hükümler derlenmiş izin değildir. Farklı origin bağlantıları okunmuş/güvenilir sayılmaz. Belirsizlik CLARIFICATION_REQUIRED; dış yürütme kapalı. |
| Metot/hız/kapsam | Kaynaktaki dört açık alan execution_constraints/policy hash'ine bağlanır. GuestSendAuthority transaction'ında gerçek metot, tüketilen bütçe, gönderim aralığı ve UNKNOWN concurrency slotu denetlenir. | Yalnız GET/HEAD, concurrency1, 1–100 toplam bütçe; mevcut hesap planı GET ve en az8 ister. Kali gerçek alıcı zaman/sayıları ve yerel limit-validator negatif sayaçları ayrı kanıttır. Teslim edilen ortak kota, kalıcı kaynak/onaylı hedef origin kesişimleriyle kampanyaları birlikte sayar; yeni session/restart kullanım sıfırlamaz. Genel program aliasları, ayrı hesap kotası ve süre/yenileme semantiği çözülmedi. Son karar–ilk bayt yarışı sürer. |
| Araştırma planlayıcısı | Mevcut amaç/yetenek eşlemesi; dört ayrı profil, sekiz bağlı bacak; her bacak kaynak/onay/STOP/EMERGENCY ve tek kullanımlık karar gerektirir. | Deterministik dar plan; genel LLM planlayıcı veya yeni açık sınıfı yok. Kaynakta listelenmiş açık girişten tek anonim GET ile bounded aday keşfi ve ayrı araştırma onayı d53c112 paketinde doğrulandı. Model maliyeti ölçülmüyor. |
| Hesap/rol/etki modeli | İki hesap, tek nesne, kimlik/özel kayıt digest'leri ve anonim/açık kontrol. | Sahiplik ve beklenen erişim uygulama sahibinin önceden verdiği sözleşmedir. Proje bağlı özel dosya importu bu tur eklendi; PENDING_LIVE_IDENTITY, API hedef0. Uygulamadan sahiplik öğrenme henüz yok. Dış programda otomatik etki çıkarımı değildir. Çok rol/tenant ve iş akışı genellemesi açık. |
| Genellenebilir doğrulama | Ortak account_evidence/account_proof/FindingGate; bağımsız tekrar ve bütünlük. Üretim bağımsız uygulama modülünü import etmez. | Nova lab üreticisinden bağımsız SQLite receipts ve WSGI notebook kusurlu/düzeltilmiş çiftleri gerçek Kali'de doğrulandı; shared/ambiguous CONFIRMED üretmedi. Sabit URL/cevap işareti yok; operatör sözleşmesi gerekli. Genel IDOR/SQLi/XSS iddiası yok. |
| Rapor ve ürün akışı | Kaynak/kanıt/plan/engeller, ortam/mod, tamamlanma ayrımı; aynı sohbet SQLite kaydı ve salt-okuma redakte Markdown/JSON export. | Güncel paketli/API sayaç ve kalıcılık kanıtları CODEX_HANDOFF.md başındadır. İlk paketli FAILED/0-gözlem korunur; sonraki başarı kök neden çözümü değildir. |

## Desteklenen açık kaynak alanları

Kaynakta bulunan açık metot/aralık/concurrency/bütçe hükümleri korunur; operatör
tercihi program izni gibi gösterilmez. Kaynak salt okunur gözleme açıkça izin
verdiğinde desteklenen eksik sayısal sınırlar daha dar operatör tercihleriyle
ayrı onaylı plana bağlanabilir. Çelişki veya desteklenmeyen önemli hüküm kalkmaz.
Yeni sohbet/session ortak kotayı sıfırlamaz. Genel prose yorumlama eksiktir.

## Güncel belge ve hesap sınırı

- `d53c112`: discovery1 + ayrı hesap8, pozitif/negatif native Kali kabulü tarihsel
  olarak mevcut; bu turun yeniden üretilmiş kanıtı değildir.
- Proje bağlı 0600 v2/KALI import: credential UI/audit'e çıkmaz; silinmiş kayıt
  legacy hesaba düşmez. Kimlik/nesne digest'lerini önceden hazırlama zorunluluğu
  devam eder. Yeni API testi hedefe0, canlı kimlik veya sahiplik testi değildir.
- HackerOne örneğinin statik cevabı JS kabuğu olarak yeniden üretildi. Resmî
  guidelines ve scope Codex tarayıcısında girişsiz görüldü; bu Nova içinde
  dinamik edinim desteği veya anlam doğruluğu kabulü değildir. Platform adaptörü,
  iki gerçek programla bağımsız beklenen liste ve login oturum bağlantısı açık.
- Cookie/cache/script sınırı mevcut dar Bearer/JSON taşımasına aittir; cookie
  login desteği, storage/SW/logout tam matrisi ve ikinci motor iddiası yok.

## İlk sınırlı gerçek programa geçmeden önce

1. Bağlı resmî hükümleri, koşullu metotları ve program/hesap genelindeki kotaları
   eksiksiz, uygulanabilir ve yeniden onaylanabilir bir yetki sözleşmesine çevirmek.
2. Gerçek programın izin verdiği hesap/nesne sahipliği ve etki kanıtını sağlamak;
   laboratuvar beyanını gerçek etki doğrulaması yerine kullanmamak.
3. Paketli aralıklı gönderim/Chrome başlangıç hatalarının kök nedenini belirlemek;
   bilinmeyen sonucu tekrar etmeden güvenilir sınırlı araştırma kabulünü tamamlamak.

Viewer ve temiz ortam taşınabilirliği bu tur kapsam dışı kaldı.
GitGuardian resmî olay eşleşmesi **açık/doğrulanmamış**; OAuth/kapatma yapılmadı.
