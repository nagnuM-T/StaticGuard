"""StaticGuard'ın yerel tarayıcı arayüzü."""
import hashlib
import json

import streamlit as st

from analyzer import MAX_BYTES, VERSION, analyze

st.set_page_config(page_title="StaticGuard", page_icon="🛡️", layout="wide")
st.title("🛡️ StaticGuard")
st.caption(f"Zararlı Dosya Analizi için Statik Malware Analiz Aracı • v{VERSION} • Bitirme Projesi")
st.info("Bu program dosyayı çalıştırmaz. Risk puanı kesin zararlılık teşhisi değildir.")

with st.sidebar:
    st.header("Proje menüsü")
    st.write("✅ Hash / dosya türü")
    st.write("✅ Strings / URL / IP")
    st.write("✅ Hex önizleme")
    st.write("✅ PE analizi")
    st.write("✅ YARA-X kuralları")
    st.write("✅ JSON raporu")
    st.divider()
    st.caption("İlk hafta: yerel prototip. PDF raporu ve analiz geçmişi sonraki aşamadır.")

file = st.file_uploader("Analiz etmek istediğin dosyayı seç", type=None)
if file is not None:
    st.write(f"**Seçilen dosya:** {file.name}")
    st.write(f"**Boyut:** {file.size:,} bayt")
    if file.size > MAX_BYTES:
        st.error("İlk sürüm en fazla 20 MiB boyutunda dosyaları kabul eder.")
    else:
        data = file.getvalue()
        fingerprint = hashlib.sha256(data).hexdigest()
        if st.button("🔍 Analizi başlat", type="primary"):
            try:
                with st.spinner("Dosya çalıştırılmadan inceleniyor..."):
                    st.session_state["rapor"] = analyze(data, file.name)
                    st.session_state["dosya_kimligi"] = fingerprint
            except Exception as exc:
                st.error(f"Analiz sırasında hata: {type(exc).__name__}: {exc}")
        if st.session_state.get("dosya_kimligi") == fingerprint:
            result = st.session_state["rapor"]
            a, b, c = st.columns(3)
            a.metric("Risk puanı", f"{result['risk_puani']}/100")
            b.metric("Risk seviyesi", result["risk_seviyesi"])
            c.metric("YARA eşleşmesi", len(result["yara_eslesmeleri"]))
            st.caption("Risk puanı kalibre edilmiş bir olasılık değildir; örnek ağırlıklarla hesaplanır.")
            tabs = st.tabs(["📄 Özet", "🔎 Dosya içeriği", "🧩 PE analizi", "🛡️ YARA ve risk", "💾 Hex / Rapor"])
            with tabs[0]:
                st.subheader("Dosya bilgileri")
                st.write("**Tür:**", result["dosya_turu"])
                st.write("**Entropi:**", f"{result['entropi']}/8")
                st.write("**SHA-256:**")
                st.code(result["hash"]["sha256"])
                with st.expander("MD5 ve SHA-1 değerleri"):
                    st.json(result["hash"])
                st.subheader("Tespit edilen bulgular")
                if result["bulgular"]:
                    st.dataframe(result["bulgular"], use_container_width=True, hide_index=True)
                else:
                    st.success("Puanlanan gösterge bulunmadı. Bu, dosyanın mutlaka güvenli olduğu anlamına gelmez.")
                for warning in result["uyarilar"]:
                    st.warning(warning)
            with tabs[1]:
                st.subheader("Dosyanın içindeki okunabilir metinler")
                st.caption("İlk 180 ASCII/UTF-16LE dize; yalnızca görüntülenir, çalıştırılmaz.")
                if result["metinler"]:
                    st.dataframe(result["metinler"], use_container_width=True, hide_index=True)
                else:
                    st.write("Okunabilir metin tespit edilmedi.")
                st.subheader("URL ve IP adresleri")
                st.write("**URL'ler:**", result["url"] or "Bulunamadı")
                st.write("**IP adresleri:**", result["ip_adresleri"] or "Bulunamadı")
                st.write("**Şüpheli API adı göstergeleri:**", result["api_gostergeleri"] or "Bulunamadı")
            with tabs[2]:
                st.subheader("Windows PE dosya yapısı")
                if result["pe"]:
                    pe = result["pe"]
                    st.write("**Mimari:**", pe["mimari"])
                    st.write("**Giriş noktası:**", pe["giris_noktasi_rva"])
                    st.write("**Bölümler:**")
                    st.dataframe(pe["bolumler"], use_container_width=True, hide_index=True)
                    st.write("**İçe aktarılan fonksiyonlar (imports):**")
                    st.dataframe(pe["importlar"], use_container_width=True, hide_index=True)
                    with st.expander("Dışa aktarılan fonksiyonlar (exports)"):
                        st.write(pe["exportlar"] or "Yok")
                else:
                    st.info("Seçilen dosya PE olmayabilir veya PE ayrıştırılamadı. PE analizi için geçerli .exe/.dll gerekir.")
            with tabs[3]:
                st.subheader("YARA-X kural eşleşmeleri")
                st.write(result["yara_eslesmeleri"] or "Eşleşme yok")
                st.subheader("Risk değerlendirme gerekçeleri")
                if result["bulgular"]:
                    st.dataframe(result["bulgular"], use_container_width=True, hide_index=True)
                else:
                    st.write("Puanlanan gösterge yok.")
                st.warning("Demo kuralları gerçek antivirüs imzaları değildir. Şüpheli gösterge ≠ kesin zararlı yazılım.")
            with tabs[4]:
                st.subheader("Ham baytlar (ilk 256 bayt)")
                st.code(result["hex_onizleme"], language="text")
                st.subheader("Analiz raporunu indir")
                report_json = json.dumps(result, ensure_ascii=False, indent=2)
                st.download_button("⬇️ JSON raporu indir", report_json,
                    file_name="staticguard_analiz_raporu.json", mime="application/json")
                st.caption("PDF raporu bir sonraki geliştirme aşamasında eklenecek.")
else:
    st.markdown("**Başlangıç testi:** `samples/temiz_ornek.txt` dosyasını yükle, ardından demo dosyasını dene.")
