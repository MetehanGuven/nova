# Paket düzeltme notu

- Önceki çevrimdışı paket kimliği (`pilot check` içindeki `package_sha256`): `e0034d461a2003e301e4620ad91c48f928e123272c451ed5bf8904790a1b1af2`.
- Bu düzeltmede Q03 gold gerekçesi, gerçek `ev09.basis=logical_profile_contract` kaynağına göre düzeltildi. `GOLD_REVIEW_TR.md` içindeki Q03/Q04 bağı ve Q11/Q12 politika atıfları gerçek `ev09`, `ev12`, `ev13`, `ev14` kimliklerine eşlendi; hatalı eski taslak etiketleri inceleme metninden kaldırıldı.
- Runner, gelen üretim yanıtının ham güvenli kaydını ve usage bilgisini final JSON/refusal/kesilme denetiminden önce kaydeder. Güvenilir usage teknik olarak başarısız yanıtlar için de kullanım maliyetine eklenir.
- Zaman aşımı/bağlantı/provider hatasıyla yanıt alınmaması veya eksik/geçersiz usage, ilgili üretim ücretini `UNKNOWN` yapar. Bilinen önceki usage tutarı subtotal olarak korunur; bilinmeyen ücret varken üretim toplam maliyet tahmini `null` olur. Metadata token sayım ücretinin bilinmediği ve rezervin fatura/toplam sağlayıcı harcama sınırı olmadığı bilgisi korunur.
- `inputs.json`, model girdileri, model kimliği, sıra, gold etiketleri, başarı eşiği, token/çağrı/süre sınırları değiştirilmedi. Yeni canlı çağrı yapılmadı.
