# 🛡️ StaticGuard — İlk Hafta Prototipi v0.2.0

CachyOS / Arch Linux ve Python 3.14 üzerinde geliştirilmesi hedeflenen eğitim amaçlı **yerel statik dosya analiz aracı**.
Analiz edilen dosyalar **çalıştırılmaz**. Bu araç bir antivirüs değildir; gösterilen puanlar kesin teşhis değildir.

## Kurulum (CachyOS)

```bash
sudo pacman -Syu
sudo pacman -S --needed python python-pip unzip git
cd ~/StaticGuard_Hafta1
python -m venv .venv
.venv/bin/python -m pip install --upgrade pip
.venv/bin/python -m pip install -r requirements.txt
```

Klasörünüz farklı yerdeyse `cd` komutunu değiştirin. Komutlar fish ve bash altında çalışır. **Sanal ortamı etkinleştirmek zorunlu değildir.**

## Başlat

```bash
cd ~/StaticGuard_Hafta1
.venv/bin/python -m streamlit run app.py
```

Tarayıcı: <http://127.0.0.1:8501>

## Canlı demo

1. `samples/temiz_ornek.txt` dosyasını yükleyin. Analize basın. Hash ve düşük gösterge puanını gösterin.
2. `samples/demo_supheli_gostergeler.txt` dosyasını yükleyin. Metin, URL, IP, YARA ve risk bulgularını gösterin.
3. `Hex / Rapor` sekmesinde ilk 256 baytı gösterin ve JSON raporunu indirin.
4. Gerçek bir **güvenilir Windows EXE/DLL** dosyanız varsa `PE analizi` sekmesinden başlık, bölüm ve importları gösterin. Diğer örnekler metin dosyasıdır, PE özelliği onlarda çalışmaz.

> DEMO UYARISI: `demo_supheli_gostergeler.txt` **gerçek zararlı yazılım değildir**, sadece işaretleyici metinleri barındırır. Bu dosyadan güvenlik tespit doğruluğu ölçülmez.

## Testleri çalıştır

```bash
cd ~/StaticGuard_Hafta1
.venv/bin/python -m unittest discover -s tests -v
```

`OK` başarılı test demektir. `skipped` varsa ilgili kütüphane test ortamında kurulu değildir; terminaldeki kurulum çıktısını kontrol edin.

## Dosyalar ne işe yarar?

- `app.py`: Streamlit arayüzü (yükle, sekmeleri göster, rapor indir).
- `analyzer.py`: hash, tür tespiti, entropi, strings, PE, YARA-X, değerlendirme.
- `rules/egitim_kurallari.yar`: YARA-X örnek kurallar.
- `samples/`: Güvenli eğitim dosyaları.
- `tests/`: Otomatik doğrulama testleri.
- `requirements.txt`: Python kütüphaneleri.

## Sınırlamalar ve dikkat

- En fazla 20 MiB; dosya önce belleğe okunur.
- Metin çıkarma ASCII ve UTF-16LE için sınırlı sayıda örnek üretir; her tür gizli içeriği çözmez.
- Linux ELF, ZIP, PDF tanınır fakat ilk haftada bu biçimlerin iç yapıları ayrıntılı ayrıştırılmaz.
- PE başlıkları ve importlar statik yapıdadır; API'nin gerçekten çağrıldığını göstermez.
- Demo YARA kuralları gerçek tehdit imzaları değildir.
- Harici hizmetlere dosya gönderilmez; uygulama `127.0.0.1` üzerinde yerel çalışır.
- Bilinmeyen / riskli dosyalar için izole VM kullanın. Programın analiz yapması dosyanın güvenle paylaşılabileceği anlamına gelmez.
- Risk ağırlıkları örnektir, istatistiksel model kalibrasyonu yapılmamıştır.

## Sonraki aşamalar

PDF raporu, analiz geçmişi (SQLite), tam hex görüntüleme, daha kapsamlı PE analizi, güvenli benchmark seti, yanlış pozitif analizi ve paketleme.
