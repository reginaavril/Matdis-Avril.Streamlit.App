import streamlit as st
import math
import random
import hashlib
import time

# --- PAGE CONFIGURATION AND DISPLAY (KONFIGURASI DAN TAMPILAN HALAMAN) ---
st.set_page_config(
    page_title="Dashboard Kriptografi RSA & Digital Signature",
    layout="wide",
    initial_sidebar_state="expanded"
)

# Main Title
st.title("🛡️ Dashboard Kriptografi RSA & Digital Signature")
st.markdown("Implementasi simulasi algoritma RSA (Rivest–Shamir–Adleman) dan proses Tanda Tangan Digital.")

# --- RSA MATHEMATICS HELPER FUNCTIONS (FUNGSI BANTU MATEMATIKA RSA) ---

# Function to check if a number is prime (Fungsi untuk memeriksa bilangan prima)
def is_prime(n, k=5):
    """Checks if number n is prime."""
    if n <= 1: return False
    if n <= 3: return True
    if n % 2 == 0 or n % 3 == 0: return False
    
    # Simple primality test for smaller numbers
    if n < 20000: 
        i = 5
        while i * i <= n:
            if n % i == 0 or n % (i + 2) == 0:
                return False
            i += 6
        return True
    return True # Assume prime for large inputs in demo

# Function to calculate Greatest Common Divisor (GCD) (Fungsi untuk menghitung GCD)
def gcd(a, b):
    """Calculates the Greatest Common Divisor (GCD) of a and b."""
    while b:
        a, b = b, a % b
    return a

# Function to calculate Modular Multiplicative Inverse (d) (Fungsi untuk menghitung invers modular)
def mod_inverse(a, m):
    """Calculates the modular inverse of a mod m (d = a^-1 mod m)."""
    m0 = m
    y = 0
    x = 1
    if m == 1:
        return 0
    while a > 1:
        q = a // m
        t = m
        m = a % m
        a = t
        t = y
        y = x - q * y
        x = t
    if x < 0:
        x = x + m0
    return x

# Function to Calculate Modular Exponentiation (a^b mod n) (Fungsi untuk menghitung a^b mod n)
def power(a, b, n):
    """Calculates (a^b) mod n. Used for encryption and decryption."""
    res = 1
    a %= n
    while b > 0:
        if b & 1:
            res = (res * a) % n
        b >>= 1
        a = (a * a) % n
    return res

# --- MAIN RSA FUNCTIONS (FUNGSI UTAMA RSA) ---

# Function to generate keys (n, e, d) (Fungsi untuk menghasilkan kunci)
def generate_keys(p, q):
    """Generates RSA keys from two prime numbers p and q."""
    if not isinstance(p, int) or not isinstance(q, int):
         return None, "Input P dan Q harus berupa bilangan bulat."
         
    if p <= 1 or q <= 1:
        return None, "Bilangan prima harus lebih besar dari 1."
        
    if not is_prime(p) or not is_prime(q):
        return None, "Kedua bilangan harus prima!"
    if p == q:
        return None, "p dan q tidak boleh sama!"
    
    # 1. Calculate n
    n = p * q
    
    # 2. Calculate Euler's totient function (phi)
    phi = (p - 1) * (q - 1)
    
    # 3. Choose e (public key exponent)
    e = random.randrange(2, phi)
    while gcd(e, phi) != 1:
        e = random.randrange(2, phi)
        
    # 4. Calculate d (private key exponent)
    d = mod_inverse(e, phi)
    
    return {
        "p": p, 
        "q": q, 
        "n": n, 
        "phi": phi, 
        "e": e, 
        "d": d
    }, None

# Function to encrypt text (using ASCII representation) (Fungsi untuk enkripsi teks)
def encrypt(public_key, plaintext):
    """Encrypts plaintext using the public key (e, n)."""
    e, n = public_key
    
    # Convert each character to ASCII value, then encrypt using c = m^e mod n
    cipher_int = [power(ord(char), e, n) for char in plaintext]
    
    # Convert encrypted integers back to a comma-separated string
    ciphertext = ','.join(map(str, cipher_int))
    return ciphertext

# Function to decrypt text (Fungsi untuk dekripsi teks)
def decrypt(private_key, ciphertext):
    """Decrypts ciphertext using the private key (d, n)."""
    d, n = private_key
    
    # Convert the comma-separated ciphertext string back to a list of integers
    cipher_int = [int(block) for block in ciphertext.split(',') if block.strip()]
    
    # Decrypt using m = c^d mod n, then convert back to ASCII characters
    decrypted_int = [power(block, d, n) for block in cipher_int]
    
    # Join the decrypted characters
    plaintext = "".join([chr(char_int) for char_int in decrypted_int])
    return plaintext

# --- STATE MANAGEMENT & SIDEBAR (MANAJEMEN STATE DAN SIDEBAR) ---

# Initialize key state. Using 'rsa_key_data' to prevent conflicts.
if 'rsa_key_data' not in st.session_state:
    st.session_state.rsa_key_data = None
if 'p_val' not in st.session_state:
    st.session_state.p_val = 61
if 'q_val' not in st.session_state:
    st.session_state.q_val = 53
if 'ciphertext_rsa' not in st.session_state:
    st.session_state.ciphertext_rsa = ''
if 'last_message' not in st.session_state:
    st.session_state.last_message = "Dokumen ini sah dari John Doe."
if 'last_signature' not in st.session_state:
    st.session_state.last_signature = 0


# Sidebar for Key Generation
st.sidebar.header("🔑 Pembuatan Kunci RSA")

with st.sidebar.form("key_generation_form"):
    st.markdown("Masukkan dua bilangan prima berbeda ($p$ dan $q$):")
    p = st.number_input("Bilangan Prima P", min_value=1, value=st.session_state.p_val, step=1, key='p_input')
    q = st.number_input("Bilangan Prima Q", min_value=1, value=st.session_state.q_val, step=1, key='q_input')
    
    submitted = st.form_submit_button("Generate Kunci Baru")
    
    if submitted:
        # Update input values to state
        st.session_state.p_val = p
        st.session_state.q_val = q
        
        with st.spinner('Menghasilkan kunci...'):
            # Ensure input is integer before sending to function
            keys, error = generate_keys(int(p), int(q)) 
            time.sleep(1) # Loading effect
            
        if error:
            st.session_state.rsa_key_data = None
            st.error(f"Gagal generate kunci: {error}")
        else:
            st.session_state.rsa_key_data = keys
            st.success("Kunci RSA berhasil dibuat!")

# Display Active Key
st.sidebar.markdown("---")
if st.session_state.rsa_key_data:
    key_data = st.session_state.rsa_key_data 
    
    st.sidebar.subheader("Kunci Aktif")
    st.sidebar.markdown(f"**P:** `{key_data['p']}` | **Q:** `{key_data['q']}`")
    st.sidebar.markdown(f"**Modulus n:** `{key_data['n']}`")
    st.sidebar.info(f"**Kunci Publik (e, n):** `({key_data['e']}, {key_data['n']})`")
    st.sidebar.warning(f"**Kunci Privat (d, n):** `({key_data['d']}, {key_data['n']})`")
    st.sidebar.markdown(f"$\\phi(n)$: `{key_data['phi']}`") 
else:
    st.sidebar.subheader("Status Kunci")
    st.sidebar.warning("Silakan masukkan P dan Q dan generate kunci.")

# --- MAIN TABS (TAB UTAMA) ---

tab1, tab2 = st.tabs(["🔒 Enkripsi & Dekripsi RSA", "✍️ Digital Signature"])

# --- TAB 1: RSA ENCRYPTION & DECRYPTION ---
with tab1:
    st.header("Sistem Enkripsi & Dekripsi RSA")
    
    # Diagram alir proses RSA
    st.markdown("Diagram alir proses RSA: ")
    
    if st.session_state.rsa_key_data is None:
        st.error("Harap generate kunci RSA di sidebar terlebih dahulu untuk melanjutkan.")
    else:
        key_data = st.session_state.rsa_key_data
        public_key = (key_data['e'], key_data['n'])
        private_key = (key_data['d'], key_data['n'])
        
        col1_rsa, col2_rsa = st.columns(2)
        
        # Encryption
        with col1_rsa:
            st.subheader("Enkripsi Pesan")
            with st.form("encryption_form"):
                plaintext_rsa = st.text_area("Pesan Asli (Plaintext)", "Ini adalah pesan rahasia.")
                encrypt_button = st.form_submit_button("Enkripsi Pesan")
                
                if encrypt_button:
                    if plaintext_rsa:
                        # Check n size limitation
                        if key_data['n'] < 256: 
                            st.error(f"Modulus (n={key_data['n']}) terlalu kecil untuk mengenkripsi karakter ASCII (max 255). Harap gunakan bilangan prima yang lebih besar.")
                        else:
                            with st.spinner('Mengenrkripsi...'):
                                encrypted_text = encrypt(public_key, plaintext_rsa)
                                st.session_state.ciphertext_rsa = encrypted_text
                                time.sleep(0.5)
                            st.success("Enkripsi Selesai!")
                            st.markdown("**Ciphertext (Teks Terenkripsi):**")
                            st.code(encrypted_text, language='text')
                            
                    else:
                        st.warning("Pesan asli tidak boleh kosong.")
        
        # Decryption
        with col2_rsa:
            st.subheader("Dekripsi Pesan")
            
            # Retrieve ciphertext from state if previous encryption exists
            default_ciphertext = st.session_state.get('ciphertext_rsa', '')
            
            with st.form("decryption_form"):
                ciphertext_rsa = st.text_area("Ciphertext untuk Dekripsi", default_ciphertext)
                decrypt_button = st.form_submit_button("Dekripsi Pesan")
                
                if decrypt_button:
                    if ciphertext_rsa:
                        try:
                            with st.spinner('Mendekripsi...'):
                                decrypted_text = decrypt(private_key, ciphertext_rsa)
                                time.sleep(0.5)
                            st.success("Dekripsi Selesai!")
                            st.markdown("**Pesan yang Didekripsi (Plaintext):**")
                            st.code(decrypted_text, language='text')
                        except Exception as e:
                            st.error(f"Gagal mendekripsi. Pastikan ciphertext valid dan menggunakan kunci yang benar. Error: {e}")
                    else:
                        st.warning("Ciphertext tidak boleh kosong.")

# --- TAB 2: DIGITAL SIGNATURE ---
with tab2:
    st.header("Proses Digital Signature (Tanda Tangan Digital)")
    
    st.markdown("Proses ini melibatkan penggunaan kunci privat untuk *menandatangani* hash pesan, dan kunci publik untuk *memverifikasi* tanda tangan tersebut.")
    # Diagram alir proses Digital Signature
    st.markdown("Diagram alir proses Digital Signature: ")
    
    if st.session_state.rsa_key_data is None:
        st.error("Harap generate kunci RSA di sidebar terlebih dahulu untuk melanjutkan.")
    else:
        key_data = st.session_state.rsa_key_data
        public_key = (key_data['e'], key_data['n'])
        private_key = (key_data['d'], key_data['n'])
        
        # Hash Function for Digital Signature
        def hash_message(message):
            # Using SHA-256 and converting it to an integer
            return int(hashlib.sha256(message.encode('utf-8')).hexdigest(), 16)

        # Function to create Signature
        def create_signature(private_key, message):
            d, n = private_key
            
            # 1. Hash the Message
            message_hash = hash_message(message)
            
            # 2. Sign the Hash (encrypt hash with private key d)
            # Signature S = H(M)^d mod n
            signature = power(message_hash, d, n)
            return signature, message_hash

        # Function to verify Signature
        def verify_signature(public_key, message, signature):
            e, n = public_key
            
            # 1. Hash the received Message
            message_hash_received = hash_message(message)
            
            # 2. Decrypt the Signature (decrypt signature S with public key e)
            # Decrypted Hash H' = S^e mod n
            decrypted_hash = power(signature, e, n)
            
            # 3. Compare the received Hash with the Decrypted Hash
            # We use modulo n because the hash result can be very large.
            is_valid = (message_hash_received % n) == (decrypted_hash % n)
            
            return is_valid, message_hash_received, decrypted_hash

        
        col1_sig, col2_sig = st.columns(2)
        
        # Creating Signature
        with col1_sig:
            st.subheader("Pembuatan Tanda Tangan (Pengirim)")
            
            with st.form("sign_form"):
                message_to_sign = st.text_area("Pesan yang Akan Ditandatangani (M)", st.session_state.get('last_message', "Dokumen ini sah dari John Doe."))
                sign_button = st.form_submit_button("Buat Tanda Tangan")
                
                if sign_button:
                    if message_to_sign:
                        with st.spinner('Menandatangani pesan...'):
                            signature, message_hash = create_signature(private_key, message_to_sign)
                            st.session_state.last_message = message_to_sign
                            st.session_state.last_signature = signature
                            time.sleep(0.5)
                        st.success("Tanda Tangan berhasil dibuat!")
                        st.markdown("**Nilai Hash (H(M)):**")
                        st.code(hex(message_hash), language='hex')
                        st.markdown("**Tanda Tangan Digital (S):**")
                        st.code(signature, language='text')
                    else:
                        st.warning("Pesan tidak boleh kosong.")
        
        # Verifying Signature
        with col2_sig:
            st.subheader("Verifikasi Tanda Tangan (Penerima)")
            
            default_sig_msg = st.session_state.get('last_message', "Dokumen ini sah dari John Doe.")
            default_sig_val = st.session_state.get('last_signature', 0)
            
            with st.form("verify_form"):
                message_received = st.text_area("Pesan yang Diterima (M')", default_sig_msg, key='msg_rcv')
                signature_received = st.number_input("Tanda Tangan Digital (S')", value=default_sig_val if isinstance(default_sig_val, int) else 0)
                
                # Option to modify the message to test failure
                modify_message = st.checkbox("Ubah pesan yang diterima untuk uji coba kegagalan verifikasi.")
                if modify_message:
                    # Automatically modify message when checkbox is checked
                    if not message_received.endswith(" (dimodifikasi)"):
                         message_received = message_received + " (dimodifikasi)"
                    st.warning("Pesan telah diubah! Verifikasi kemungkinan besar akan gagal.")
                
                verify_button = st.form_submit_button("Verifikasi Tanda Tangan")
                
                if verify_button:
                    if signature_received > 0:
                        # Verify using the potentially modified message
                        is_valid, hash_rcv, hash_decrypted = verify_signature(public_key, message_received, int(signature_received))
                        
                        st.markdown("---")
                        st.markdown(f"**Nilai Hash Pesan Diterima (H(M')):** {hex(hash_rcv)}")
                        st.markdown(f"**Nilai Hash dari Dekripsi TTD (S^e mod n):** {hex(hash_decrypted)}")
                        
                        if is_valid:
                            st.success("✅ VERIFIKASI BERHASIL! Pesan belum diubah dan tanda tangan valid.")
                        else:
                            st.error("❌ VERIFIKASI GAGAL! Pesan telah diubah atau tanda tangan tidak valid.")
                    else:
                        st.warning("Masukkan Tanda Tangan Digital yang valid.")

st.markdown("---")
st.markdown("⚠️ **Catatan Keamanan:** Aplikasi ini bersifat *demonstrasi* dengan bilangan prima kecil. Dalam sistem nyata, bilangan prima harus sangat besar (misalnya, 2048-bit) untuk menjamin keamanan.")