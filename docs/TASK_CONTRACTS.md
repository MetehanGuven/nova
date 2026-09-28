# Görev sözleşmeleri

`tools/task_plan.py` amaç → hedef → ortam → gerekli yetenek → kapsam → beklenen kanıt alanlarını tanımlar. Registry planı sunucuda bağlar; istemci amaç veya capability değiştirerek onayı genişletemez. Bilinmeyen/desteklenmeyen amaç başka komuta düşmez. Bu parser konservatif deterministic fallback’tır; genel doğal dil AI’ı değildir. Yeni araçların sözleşme ve yürütücüyle kayıtlanması gerekir; desteklenen sınıf içindeki her ifade için yeni executor yazılmaz.

| Sınıf | Gerçek araç/yol | Sınır/başarı ölçütü |
| --- | --- | --- |
| Kali arayüz/IP | qterminal, sabit `/bin/ip -brief address`, ExperimentRunner/Gates 0–6 | Masaüstünde önce canlı Viewer karesi; ham çıktıda geçerli arayüz/adres kanıtı. Exit 0 tek başına başarı değil. Diğer cihazlar/public IP/gateway üretmez. |
| Program kuralları | Bounded HTTP edinme + SSRFGuard + deterministic extractor | URL, zaman, hash, alıntı provenance. Kaynak/alan okunmazsa soru ve durma. URL tek başına kapsam/yetki değil. Kaynak okumak kampanya başlatmaz. |
| Sınırlı araştırma/rapor | Mac controlled Chrome/CDP, mevcut kaynak politikası ve Gates | Yalnız owned yerel fixture, en çok üç read-only gözlem. Kaynak değişimi/onay/scope/emergency engelleri korunur. Bulgu ancak bağımsız doğrulanmış kayıttan; gözlem ve olasılık ayrı. |
| Kayıtlı rapor | SQLite, mevcut proje/konuşma ilişkisi | Kayıtlı kanıtı gösterir; yeni task/traffic veya rapor uydurmaz. |

Ağdaki cihaz keşfi, uzak hedef IP/DNS/sahiplik/konum bilgisi, belirtilen IP iddiasını doğrulama, Mac IP/terminal, public IP, gateway/MAC adresi, arbitrary shell ve aktif dış web testinin bu sohbet yürütme yolunda çalışan araç sözleşmesi yok. Hedef/ortam belirsizse kısa soru; açıkça desteklenmiyorsa dürüst ret. Burp’ün mevcut proxy olması aktif araştırma yeteneğinin hazır olduğunu kanıtlamaz.

`outcome_assessment` komut durumundan ayrı başarı ölçütleri/kanıt/sınır taşır ve SQLite’da saklanır. Program worker kesilirse kısmi gözlemler tamamlanmış görev diye sunulmaz. Yeniden açılan öneriler yürütülemez; model çıktısı da bu bağımsız kontrolleri atlayamaz.

Çalışma ortamı ile sorgulanan hedef ayrı alanlardır: Kali üzerinden başka bir sitenin IP adresini istemek Kali arayüz/IP görevi değildir. IP sonuç değerlendirmesi hedefin Kali guest, kapsamın LOCAL_GUEST_ONLY ve capability’nin system.network_summary olduğunu bağımsız kontrol eder. Aynı konuşmada yalnız ortamı belirten cevap eksik alanı doldurabilir; yeni amaç/komut veya yalnız “evet” bunu yapamaz.
