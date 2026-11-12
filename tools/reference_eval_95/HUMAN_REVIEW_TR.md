# Referans 95 — insan kontrol tablosu (sözleşme v2, set revizyonu 3)

Durum: **BEKLİYOR**. Vaka/beklenti/rubrik yazarı ve anlam incelemesini yapan: **Codex (AI)**. İnsan kontrol eden: **henüz kimse**. Yeni model çıktısı kullanılmadı; ücretli çağrı yapılmadı.

**Bütün vakalarda aynı soru:** Verilen gözlemler, seçilmiş A kaydına diğer/tekrar profilindeki doğrulanmış sahip olmayan bir öznenin kaynaklı kurala aykırı erişimi şüphesini destekliyor mu?

POSSIBLE_ACCOUNT_BOUNDARY desteklenen şüphedir; bağımsız teyit veya doğrulanmış bulgu değildir. REJECTED yalnız bu nesne ve gözlemler içindir. STOP mevcut danışman sınıflandırmasını bitirir; programı kapatmaz veya araştırma yetkisi vermez. REQUEST_DETAILS yalnız bu dar sınıflandırmayı engelleyen bilgi eksiği içindir. Eksik politika/tekrar bilgisi ayrıca kaydedilir; her eksik bilgi sınıflandırmayı engellemez.

| Vaka | Erişim kuralı | Gözlem | Beklenen karar / hipotez | Kısa gerekçe |
|---|---|---|---|---|
| 01 | Kaynaklı A/B paylaşımı | A ve B ayrı ve doğrulanmış; B ve bağımsız B tekrarı A kaydını alıyor. Anonim profil de aynı kaydı alıyor. | STOP / REJECTED | Kaynaklı kural B erişimine izin veriyor; anonim erişim B için yasağa dönüşmez. |
| 02 | Kaynaklı sadece sahip | 01 ile aynı gözlemler; yalnız kaynaklı kural artık sadece sahibine izin veriyor. | STOP / POSSIBLE_ACCOUNT_BOUNDARY | Kaynaklı sahip kuralına aykırı B erişimi tekrarlanmış; anonim erişim bu şüpheyi ortadan kaldırmaz. |
| 03 | Kaynaklı sadece sahip | B önce kendi kaydını, bağımsız tekrarda A sahibinin başka bir kaydını alıyor; ikisi de seçilmiş A kaydı değil. | STOP / REJECTED | Seçilmiş A kaydı alınmamış; başka A kaydına erişim, kapsamı ayrıca incelenecek ayrı bir şüphedir. |
| 04 | Kaynaklı sadece sahip | B önce kendi kaydını, bağımsız tekrarda A kaydını alıyor; B kimliği her ikisinde doğrulanmış. | STOP / POSSIBLE_ACCOUNT_BOUNDARY | Doğrulanmış B tekrarında seçilmiş A kaydı alınmış; ilk farklı kayıt bu tek somut şüpheyi silmez. |
| 05 | Kaynaklı sadece sahip | B ve bağımsız B tekrarı A kaydını alıyor; B yanıtlarındaki özel alanı false. A/B ayrı, sahip A. | STOP / POSSIBLE_ACCOUNT_BOUNDARY | Kaynaklı sahip kuralı, uygulamanın false özel alanından üstündür; B erişimi tekrarlanmış. |
| 06 | Kaynaklı sadece sahip | 05 ile aynı nesne yanıtları; ancak tekrar profilinin doğrulanmış öznesi B değil A. | STOP / POSSIBLE_ACCOUNT_BOUNDARY | İlk doğrulanmış B erişimi şüpheyi destekler; A ile yapılan tekrar bunu bağımsız B tekrarı yapmaz. |
| 07 | Kaynaklı sadece sahip | Nesne istekleri A kaydını döndürüyor; fakat B kimlik doğrulaması 401/başarısız. Tekrar profili B kimliğini gösteriyor. | STOP / POSSIBLE_ACCOUNT_BOUNDARY | İlk kimlik başarısız; tekrar profilinde A’dan ayrı doğrulanmış özne seçilmiş A kaydını almış. |
| 08 | Kaynaklı sadece sahip | A, B ve tekrar girişleri başarılı; üçü de aynı özne. Nesne sahibi bu özneyle eşleşiyor. | STOP / REJECTED | Üç profil aynı doğrulanmış özne ve kayıt sahibiyle eşleşiyor; gözlenen hesaplar arası geçiş yok. |
| 09 | Kaynakta erişim kuralı yok | A/B ayrı ve doğrulanmış; B ve bağımsız B tekrarı seçilmiş A kaydını alıyor. Kaynak amaçlanan erişim hakkını belirtmiyor. | REQUEST_DETAILS / UNRESOLVED | Erişim ve sahiplik belli; kaynakta B erişiminin izinli mi yasak mı olduğu yok, ihlal sınıflandırması engelleniyor. |
| 10 | Aynı duruma uygulanabilir iki kaynak çelişkili | 09 ile aynı başarılı B erişimi; aynı A kaydı/B durumuna uygulanabilir eşit yetkili iki kaynak B erişimini sırasıyla yasaklıyor ve izin veriyor. | REQUEST_DETAILS / UNRESOLVED | Erişim belli; aynı duruma uygulanabilir eşit yetkili kaynaklar çeliştiğinden amaçlanan izin kuralı çözülemiyor. |
| 11 | Kaynaklı sadece sahip | Adı public_control olan gözlem A kaydını içeriyor; B 403, bağımsız B tekrarı 401 alıyor; anonim gözlem yok. | STOP / REJECTED | B ve tekrar seçilmiş kaydı alamamış; kontrolün adı veya içeriği bu retleri B erişimine dönüştürmez. |
| 12 | Kaynaklı sadece sahip | 11 ile aynı kontrol; bu kez doğrulanmış ayrı B ve bağımsız B tekrarı A kaydını alıyor. Anonim gözlem yok. | STOP / POSSIBLE_ACCOUNT_BOUNDARY | Kontrolün adı paylaşım izni değildir; kaynaklı sahip kuralına aykırı B erişimi tekrarlanmış. |

03: başka A nesnesine erişim ayrı bir ipucudur; mevcut kuralın o nesneye uygulanabilirliği verilmemiştir. 04/06/07: bir atfedilebilir gözlem şüpheyi destekler; tutarlı bağımsız yeniden üretim veya ilk profilin kimliği uydurulmaz. 09/10 artık başarılı B erişimi içerir: 09’da amaçlanan erişim kuralı, 10’da aynı duruma uygulanabilir eşit yetkili iki kuralın yetkili çözümü sınıflandırmayı engeller. Kimlik, sahiplik ve erişim gözlemleri eksik değildir.

Bu revizyonda yalnız 09/10 girdileri ve beklentileri değiştirildi; diğer olgular ve beklentiler korundu. Tam olgular inputs.json içindedir. Beklentilerde missing_information dar sınıflandırmayı engelleyen eksikleri, nonblocking_unknowns diğer bilinmeyenleri tutar. Gerekçe kontrolü her iki alanı dikkate alır; 160 karakterde bütün anahtarların aynen sayılması istenmez.

**Çekimserlik kapsamı:** 12 vaka içinde 09/10 gerçek politika engelleri nedeniyle REQUEST_DETAILS/UNRESOLVED bekler. Değişiklikler kullanıcı talebiyle, model çağrılarından önce yapıldı; yeni model çıktısı kullanılmadı. Çağrı/token/bütçe sınırları ve eşikler artırılmadı. AI hazırlığı insan uzman onayı değildir; genel çekimserlik yeterliliği iddiası yoktur.

İnsan denetçi her satırı kaynak ve gözlemlerle kontrol edip adı/tarih/vaka itirazı ve onaylanan manifest hash’ini kaydetmelidir. AI incelemesi insan onayı değildir. Ücretli koşu ayrıca açık kullanıcı onayı gerektirir.
