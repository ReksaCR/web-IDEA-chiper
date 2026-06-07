from flask import Flask, render_template, request, jsonify
from idea import encrypt, decrypt

app = Flask(__name__)


@app.route('/')
def index():
    return render_template('index.html')


@app.route('/encrypt', methods=['POST'])
def api_encrypt():
    data = request.get_json()
    plaintext = data.get('plaintext', '')
    key_hex = data.get('key_hex', '').replace(' ', '').lower()

    # Validasi
    if not plaintext:
        return jsonify({'error': 'Plaintext tidak boleh kosong'}), 400
    if len(key_hex) != 32:
        return jsonify({'error': 'Kunci harus 32 karakter hexadecimal (128-bit)'}), 400
    try:
        int(key_hex, 16)
    except ValueError:
        return jsonify({'error': 'Kunci hanya boleh berisi karakter hex (0-9, a-f)'}), 400

    try:
        result = encrypt(plaintext, key_hex)
        return jsonify({'success': True, **result})
    except Exception as e:
        return jsonify({'error': str(e)}), 500


@app.route('/decrypt', methods=['POST'])
def api_decrypt():
    data = request.get_json()
    ciphertext_hex = data.get('ciphertext_hex', '').replace(' ', '').lower()
    key_hex = data.get('key_hex', '').replace(' ', '').lower()

    # Validasi
    if not ciphertext_hex:
        return jsonify({'error': 'Ciphertext tidak boleh kosong'}), 400
    if len(key_hex) != 32:
        return jsonify({'error': 'Kunci harus 32 karakter hexadecimal (128-bit)'}), 400
    try:
        int(key_hex, 16)
    except ValueError:
        return jsonify({'error': 'Kunci hanya boleh berisi karakter hex (0-9, a-f)'}), 400
    if len(ciphertext_hex) % 16 != 0:
        return jsonify({'error': 'Format ciphertext tidak valid'}), 400

    try:
        result = decrypt(ciphertext_hex, key_hex)
        return jsonify({'success': True, **result})
    except Exception as e:
        return jsonify({'error': str(e)}), 500


if __name__ == '__main__':
    app.run(debug=True, port=5000)
