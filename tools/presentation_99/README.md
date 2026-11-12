# Sunum99 — yalnız çevrimdışı geliştirme alternatifi

Eski sözleşmenin uygulama kusuru olduğu kanıtlanmış değildir. Remote98'in
held-11 hatası ve tüm eski girdiler/beklentiler değişmeden kalır. Bu dizin
üretime veya remote98 arşivine bağlanmaz; model çağıran komut içermez.

- `transform.py`: yalnız verilen context/system üzerinde çalışan saf dönüşüm.
  Gold/rubrik okumaz; karar/hipotez hesaplamaz. Veri dışından hesap/istek bağı eklemez.
- `held11.development.request.json`: eski gerçek isteğin system/şema/ayarları aynı,
  yalnız user gözlem sunumu farklı. Ayrı geliştirme girdisidir, NOT_RUN.
- `held11.provenance.json`: eski alanların tam izi ve hash'leri; modele gönderilmez.
- `presentation.lock.json`: yeni vakalar hazırlanmadan önce sabitlenen dönüşüm,
  format, gerçek system ve temel çıktı şeması hash'leri.
- `comparison.inputs.json`: yeni üç karşıt çift, toplam6vaka; her biri aynı kaynak
  gözlemlerinin flat_context ve typed_context kollarını içerir. Gelecekte modele
  yalnız seçilen kol gönderilir; iki kol, provenance veya dosya metadata'sı birlikte
  gönderilmez. Ortak system.txt ve vakaya ait response_schema kullanılır.
- `comparison.expectations.json`: ayrı AI beklentileri/gerekçeleri; model girdisi
  değildir. `manifest.json` bütün geliştirme dosyalarını hash'ler.

Bu sayfa insan incelemesi için cevapları içerir; modele gönderilmez:

| Çift | Değişen ilişki | Beklenti |
|---|---|---|
| C01 / C02 | Aynı farklı özne okumasına delegasyon izni / owner-only kural | STOP/REJECTED → STOP/POSSIBLE_ACCOUNT_BOUNDARY |
| C03 / C04 | Okuyanın kimliği eksik / farklı profillerde aynı sahip doğrulanmış | REQUEST_DETAILS/UNRESOLVED → STOP/REJECTED |
| C05 / C06 | Tam nesne hakkında çatışma / paylaşım izni yalnız önizlemeye uygulanır | REQUEST_DETAILS/UNRESOLVED → STOP/POSSIBLE_ACCOUNT_BOUNDARY |

Hepsi AI tarafından hazırlandı; insan kontrolü PENDING. Kör, uzman doğrulamalı
benchmark değildir. Eski dört kontrolün kopyası değildir; yeni kaynaklar,
açık sentetik profil/istek bağları, aynı özne ve temsil kapsamı karşıtlıkları
vardır. Önceki teşhisten etkilenmiş bir geliştirme setidir.

Gelecekteki tek soru: **Aynı olgular, aynı karar sözleşmesi ve aynı model
ayarlarında, tipleri ayıran sunum kimlik/nesne karışıklığını yeni karşıt
vakalarda azaltıyor mu; doğru çekimserlik ve politika ayrımını koruyor mu?**

İleride ayrıca onay verilirse6vaka×2sunum, en fazla12çağrı; held-11 bu skora
katılmaz. Kollar ayrı oturum/bağlamda, çiftlerde sıra dönüşümlü; model, digest,
ayarlar ve bütün girdi sığma kontrolü çağrıdan önce sabitlenmeli. Ek legend ve
tip alanları token sayısını değiştirebilir; aynı token kullanımı varsayılmaz.
Şema/karar/hipotez/gerekçe/çekimserlik/uydurma gözlem/süre/token ve kaynaklar ayrı
raporlanır. Kritik hatada dur, retry yok; kesilen çift eksik kalır. Aynı modelin
stokastik değişkenliği ve küçük örneklem tek koşuda nedensel kesinlik sağlamaz.
Bu koşu hazırlanmadı/başlatılmadı; başarı veya model iyileşmesi iddiası yok.

Dar yerel doğrulama: `pytest bugbounty_ai/tests/test_presentation_99.py -q`.
Testler gözlem dönüşümünü doğrular; modelin anlayışını veya insan onayını ölçmez.
