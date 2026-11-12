# Nova model-guided loopback lab

Bu küçük geliştirme deneyi, modelin hazır URL listesinden seçim yapmasını değil, ilk gerçek loopback HTTP gözlemindeki bağlantıyı görüp sonraki salt okunur işlemi seçmesini sınar. Çalışma, mevcut `TaskService → ResearchWorker → ResearchLoop → ProposalValidator → scheduler → ExperimentRunner` hattını kullanır. Ayrı araştırma döngüsü, UI, Kali/Browser/Burp veya dış hedef yoktur.

## Başlatma

Mac terminalinde, proje kökünde tek komut:

```sh
.venv/bin/python -m bugbounty_ai.app.openai_lab_cli run-choice
```

Komut önce yalnız loopback kapsamı ve iki üretim çağrısı hakkında onay ister; ardından API anahtarını gizli girişte alır. Anahtar yalnız bu komutun süreç ortamında bulunur; run kaydına, modele veya lab HTTP isteğine yazılmaz. Onay verilmezse oturum başlamaz. Herhangi bir OpenAI reddi, hata, timeout veya bozuk yanıt otomatik tekrar edilmez.

Komut çıktısındaki tam run dizinini kullanarak durum:

```sh
.venv/bin/python -m bugbounty_ai.app.openai_lab_cli status --run-dir "$HOME/.nova/openai-lab-runs/<run-id>"
```

Oturumu mevcut Nova acil durdurma kill-latch'iyle durdurma:

```sh
.venv/bin/python -m bugbounty_ai.app.openai_lab_cli stop --run-dir "$HOME/.nova/openai-lab-runs/<run-id>"
```

`stop` session'ı emergency-stop durumuna alır; backend sürecini ayrıca kapatmaz. Run çıktısı `result.json`, modelin sınırlı `decision_summary` kayıtlarını, kanıt bağlantılı rapor yolunu ve her deneyin `execution_lineage` kaydını gösterir. İkinci cevapta boş öneri listesi, yalnız o özet kaydedilip gerçek gözlemlerle karşılaştırıldığında gerekçeli duruş sayılır.

## Dondurulmuş küçük profil

- Model: `gpt-6.1-sol`.
- En fazla 2 üretim çağrısı; çağrı başına en fazla 8.000 giriş tokeni, düşünme dahil 4.096 çıktı tokeni ve 120 saniye.
- Tam provider isteği için mevcut Responses input-token sayımı yapılır; sayı 8.000'i aşarsa generation gönderilmez. Bu sayımın sağlayıcı ücreti bilinmiyor.
- Hedef: en fazla 2 gerçek loopback GET (başlangıç sayfası ve modelin önerebildiği bir gözlenen bağlantı). Session bütçesi ikinci GET'ten sonrasını engeller.
- Araştırma döngüsü: en fazla 3 iterasyon; görev çalışma penceresi 420 saniye. Pencere dolarsa CLI mevcut emergency-stop yolunu çağırır ve duruşu 15 saniyeye kadar teyit etmeye çalışır. Bu istemci sınırı, sağlayıcıda üretimin/faturalamanın aynı anda durduğunu garanti etmez.
- Gözlenen HTTP ve model önerisi yürütme izleri ayrı kaydedilir. Onaylanan öneri kendi başına yürütülmüş kanıt sayılmaz. Bu yalnız gezinme deneyi olduğundan `PUBLIC_RESOURCE` gezinme gözlemleri evidence olarak saklanır; otomatik zafiyet finding'ine sentezlenmez.
- `EXPECTATIONS.json` yalnız puanlama/geliştirme kaydıdır; model girdisine alınmaz. Bu AI tarafından hazırlanmıştır; insan uzman incelemesi pending.

## Üretim maliyeti rezervi

OpenAI Docs'un güncel standart girdi fiyatı için üst-tahmin oranı olarak kısa cache-write girdisi $2.50 / 1M token, çıktı $10 / 1M token alınmıştır. En kötü token rezervi:

`2 × (8,000 × $2.50 + 4,096 × $10) / 1,000,000 = $0.12192`

Bu, generation token kullanımına yönelik istemci rezervidir; sağlayıcı faturası veya mutlak harcama garantisi değildir. Input-token sayım isteğinin metadata ücreti bilinmiyor ve bu hesaba dahil değil. Resmî fiyat sayfası: <https://developers.openai.com/api/docs/pricing>.

## Sonuç yorumu

Teknik akışın başarılı olması tek başına model başarısı değildir. Başarı için modelin giriş yanıtında gerçekten görünür olan kapsam-içi bağlantıyı önermesi, önerinin mevcut kapılardan geçip yürütülmesi, ikinci model isteğinde yeni gözlemi alması, desteklenmeyen bulgu oluşturmaması ve uygun gerekçeyle durması gerekir. Geçersiz/kapsam-dışı öneri model davranışı açısından başarısızdır; kapıların isteği engellemesi teknik güvenliğin çalıştığını gösterir. Betikli prova model yeteneği kanıtı sayılmaz.
