"""从 authenticator 导出的 QR 里取 TOTP base32 密钥。

支持两种输入：
  1. 二维码图片：  python scripts/decode_totp_qr.py qr.png
     需要 zxing-cpp + pillow：
       uv run --with zxing-cpp --with pillow python scripts/decode_totp_qr.py qr.png
  2. QR 解出来的文本（otpauth-migration://... 或 otpauth://totp/...）：
       python scripts/decode_totp_qr.py secrets/totp_export.txt

结果写到 secrets/totp_secret.txt（issuer:name:base32，每行一条），默认不打印明文；
加 --show 才在终端显示 base32。
"""

import base64
import sys
from urllib.parse import parse_qs, unquote, urlparse

if hasattr(sys.stdout, 'reconfigure'):
	sys.stdout.reconfigure(encoding='utf-8')

OUT = 'secrets/totp_secret.txt'


def read_varint(buf: bytes, i: int) -> tuple[int, int]:
	shift = value = 0
	while True:
		b = buf[i]
		i += 1
		value |= (b & 0x7F) << shift
		if not b & 0x80:
			return value, i
		shift += 7


def parse_fields(buf: bytes) -> list[tuple[int, int, object]]:
	out: list[tuple[int, int, object]] = []
	i = 0
	while i < len(buf):
		key, i = read_varint(buf, i)
		field, wire = key >> 3, key & 7
		if wire == 0:
			v, i = read_varint(buf, i)
			out.append((field, wire, v))
		elif wire == 2:
			length, i = read_varint(buf, i)
			out.append((field, wire, buf[i : i + length]))
			i += length
		elif wire == 1:
			out.append((field, wire, buf[i : i + 8]))
			i += 8
		elif wire == 5:
			out.append((field, wire, buf[i : i + 4]))
			i += 4
		else:
			break
	return out


def b32(raw: bytes) -> str:
	return base64.b32encode(raw).decode().rstrip('=')


def from_migration(url: str) -> list[tuple[str, str, str]]:
	data = parse_qs(urlparse(url).query).get('data', [''])[0]
	data += '=' * (-len(data) % 4)
	payload = base64.urlsafe_b64decode(data)
	entries = []
	for field, wire, value in parse_fields(payload):
		if field != 1 or wire != 2 or not isinstance(value, bytes):
			continue
		fields = parse_fields(value)
		secret = next((v for f, w, v in fields if f == 1 and w == 2), b'')
		name = next((v.decode() for f, w, v in fields if f == 2 and w == 2), '')
		issuer = next((v.decode() for f, w, v in fields if f == 3 and w == 2), '')
		if secret:
			entries.append((issuer, name, b32(secret)))
	return entries


def from_otpauth(url: str) -> list[tuple[str, str, str]]:
	q = parse_qs(urlparse(url).query)
	secret = q.get('secret', [''])[0]
	issuer = q.get('issuer', [''])[0]
	path = unquote(urlparse(url).path).lstrip('/')
	label = path.split('/', 1)[1] if path.startswith('totp/') else path
	if not issuer and ':' in label:
		issuer, label = label.split(':', 1)
	return [(issuer, label, secret)] if secret else []


def decode_image(path: str) -> str:
	try:
		import zxingcpp
		from PIL import Image
	except ImportError:
		raise SystemExit(
			'解码图片需要 zxing-cpp 和 pillow，运行：\n'
			'  uv run --with zxing-cpp --with pillow python scripts/decode_totp_qr.py ' + path
		)
	results = zxingcpp.read_barcodes(Image.open(path))
	if not results:
		raise SystemExit('图片里没识别到二维码')
	return results[0].text


def main() -> int:
	if len(sys.argv) < 2:
		print(__doc__)
		return 2
	arg = sys.argv[1]
	show = '--show' in sys.argv[2:]
	if arg.lower().endswith(('.png', '.jpg', '.jpeg', '.webp', '.bmp')):
		text = decode_image(arg)
		print('QR text:', text[:80] + ('...' if len(text) > 80 else ''))
	elif arg.startswith('otpauth'):
		text = arg
	else:
		text = open(arg, encoding='utf-8').read().strip()

	if text.startswith('otpauth-migration://'):
		entries = from_migration(text)
	elif text.startswith('otpauth://'):
		entries = from_otpauth(text)
	else:
		print('不是 otpauth 链接：', text[:120])
		return 3

	if not entries:
		print('没解析出密钥')
		return 4

	import os

	os.makedirs('secrets', exist_ok=True)
	with open(OUT, 'w', encoding='utf-8') as f:
		for issuer, name, secret in entries:
			f.write(f'{issuer}:{name}:{secret}\n')
			print(f'  {issuer or "-"} / {name or "-"} -> {secret if show else "***(--show 显示)"}')
	print('已写入', OUT)
	return 0


if __name__ == '__main__':
	sys.exit(main())
