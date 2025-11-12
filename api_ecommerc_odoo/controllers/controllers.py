from odoo import http, fields
from odoo.http import request, Response
import json
import secrets
import datetime
import random
import requests
import jwt
import secrets
import odoo
from jwt.algorithms import RSAAlgorithm
from odoo.http import request
from odoo import http
import logging
_logger = logging.getLogger(__name__)
import datetime
import math
import logging
import logging
def get_apple_public_key(kid):
    """
    Fetch Apple's public key for verifying Apple Sign-In JWT tokens.
    kid: key ID from JWT header
    Returns: RSA public key object usable by jwt.decode()
    """

    # Apple public keys endpoint
    APPLE_KEYS_URL = "https://appleid.apple.com/auth/keys"

    try:
        response = requests.get(APPLE_KEYS_URL, timeout=5)
        if response.status_code != 200:
            raise Exception(f"Failed to fetch Apple public keys. Status code: {response.status_code}")

        data = response.json()
        keys = data.get('keys', [])

        # ابحث عن المفتاح اللي له نفس kid
        matching_key = next((key for key in keys if key['kid'] == kid), None)
        if not matching_key:
            raise Exception("No matching Apple public key found for the provided kid.")

        # تحويل المفتاح من JWK إلى PEM
        public_key = RSAAlgorithm.from_jwk(json.dumps(matching_key))
        return public_key

    except Exception as e:
        print(f"Error in get_apple_public_key: {str(e)}")
        return None


class MobileApiController(http.Controller):

    def _http_json(self, payload: dict, status: int = 200):
        """ارجاع Response بصيغة JSON."""
        return Response(json.dumps(payload), status=status, content_type='application/json')

    def _get_bearer_from_headers(self):
        auth_header = request.httprequest.headers.get('Authorization')
        if not auth_header or not auth_header.startswith('Bearer '):
            return None
        return auth_header.split(' ')[1]

    def get_apple_public_key(kid):
        keys_url = 'https://appleid.apple.com/auth/keys'
        try:
            resp = requests.get(keys_url)
            resp.raise_for_status()
            keys_data = resp.json()

            for key in keys_data.get('keys', []):
                if key.get('kid') == kid:
                    return RSAAlgorithm.from_jwk(json.dumps(key))
            return None
        except Exception as e:
            _logger.error(f"Failed to fetch Apple public keys: {e}")
            return None

    # =====================================================
    # 🔹 تسجيل الدخول الأساسي (Email / Phone + Password)
    # =====================================================
    @http.route('/mobile/login/email', type='http', auth='public', methods=['POST'], csrf=False)
    def mobile_login_email(self, **post):
        lang = request.httprequest.headers.get('Language', 'en')
        email = post.get('email')  # 👈 تم التغيير إلى 'email' ليكون أوضح
        password = post.get('password')

        if not email or not password:
            message = "Email and password are required" if lang == 'en' else "البريد الإلكتروني وكلمة المرور مطلوبان"
            return Response(json.dumps({
                "status": False, "message": message, "errors": ["email", "password"], "data": None
            }), content_type='application/json')

        user_obj = request.env['res.users'].sudo()
        # نبحث فقط عن طريق حقل 'login'
        user = user_obj.search([('login', '=', email)], limit=1)

        if not user:
            message = "User not found with this email" if lang == 'en' else "المستخدم غير موجود بهذا البريد الإلكتروني"
            return Response(json.dumps({
                "status": False, "message": message, "errors": ["email"], "data": None
            }), content_type='application/json')

        try:
            # المصادقة تتم باستخدام الإيميل والباسورد
            credentials = {'login': email, 'password': password, 'type': 'password'}
            uid = request.session.authenticate(request.db, credentials)

            if not uid:
                message = "Wrong password" if lang == 'en' else "كلمة المرور غير صحيحة"
                return Response(json.dumps({
                    "status": False, "message": message, "errors": ["password"], "data": None
                }), content_type='application/json')

            # --- نفس كود النجاح وتوليد التوكن ---
            token = secrets.token_hex(32)
            expiry = (datetime.datetime.utcnow() + datetime.timedelta(days=7)).strftime('%Y-%m-%d %H:%M:%S')
            user.sudo().write({'bearer_token': token, 'token_expiry': expiry})

            message = "Login successful" if lang == 'en' else "تم تسجيل الدخول بنجاح"
            return Response(json.dumps({
                "status": True, "message": message, "errors": [],
                "data": {
                    "user_id": user.id, "name": user.name, "email": user.login,
                    "phone": user.phone, "token": token, "token_type": "Bearer"
                }
            }), content_type='application/json')

        except Exception as e:
            _logger.error("Email Login Error: %s", e)
            message = str(e)
            return Response(json.dumps({
                "status": False, "message": message, "errors": [], "data": None
            }), content_type='application/json')

    @http.route('/mobile/login/phone', type='http', auth='public', methods=['POST'], csrf=False)
    def mobile_login_phone(self, **post):
        lang = request.httprequest.headers.get('Language', 'en')
        country_code = post.get('country_code')
        phone = post.get('phone')
        password = post.get('password')

        if not country_code or not phone or not password:
            message = "Country code, phone, and password are required" if lang == 'en' else "كود الدولة والهاتف وكلمة المرور مطلوبة"
            return Response(json.dumps({
                "status": False, "message": message, "errors": ["country_code", "phone", "password"], "data": None
            }), content_type='application/json')

        user_obj = request.env['res.users'].sudo()
        # نبحث عن طريق الهاتف وكود الدولة (بناءً على الموديل الذي أنشأناه سابقاً)
        user = user_obj.search([
            ('phone', '=', phone),
            ('country_code', '=', country_code)
        ], limit=1)

        if not user:
            message = "User not found with this phone number" if lang == 'en' else "المستخدم غير موجود برقم الهاتف هذا"
            return Response(json.dumps({
                "status": False, "message": message, "errors": ["phone"], "data": None
            }), content_type='application/json')

        try:
            # --- هذا هو الإصلاح الأهم ---
            # وجدنا المستخدم بالهاتف، ولكننا نصادق باستخدام الـ login (الإيميل) الخاص به
            credentials = {'login': user.login, 'password': password, 'type': 'password'}
            uid = request.session.authenticate(request.db, credentials)

            if not uid:
                message = "Wrong password" if lang == 'en' else "كلمة المرور غير صحيحة"
                return Response(json.dumps({
                    "status": False, "message": message, "errors": ["password"], "data": None
                }), content_type='application/json')

            # --- نفس كود النجاح وتوليد التوكن ---
            token = secrets.token_hex(32)
            expiry = (datetime.datetime.utcnow() + datetime.timedelta(days=7)).strftime('%Y-%m-%d %H:%M:%S')
            user.sudo().write({'bearer_token': token, 'token_expiry': expiry})

            message = "Login successful" if lang == 'en' else "تم تسجيل الدخول بنجاح"
            return Response(json.dumps({
                "status": True, "message": message, "errors": [],
                "data": {
                    "user_id": user.id, "name": user.name, "email": user.login,
                    "phone": user.phone, "token": token, "token_type": "Bearer"
                }
            }), content_type='application/json')

        except Exception as e:
            _logger.error("Phone Login Error: %s", e)
            message = str(e)
            return Response(json.dumps({
                "status": False, "message": message, "errors": [], "data": None
            }), content_type='application/json')
    # ===================================c==================
    # 🔹 عرض البروفايل (للتحقق من الـ Token)
    # =====================================================
    @http.route('/mobile/profile', type='http', auth='public', methods=['GET'], csrf=False)
    def get_profile(self, **kwargs):
        # 🟢 قراءة اللغة من الهيدر
        lang = request.httprequest.headers.get('Language', 'en')

        token = self._get_bearer_from_headers()
        if not token:
            message = "Missing or invalid token." if lang == 'en' else "رمز التحقق مفقود أو غير صالح."
            return Response(json.dumps({
                "status": False,
                "message": message,
                "errors": ["token"],
                "data": None
            }), content_type='application/json', status=401)

        user = request.env['res.users'].sudo().search([('bearer_token', '=', token)], limit=1)
        if not user:
            message = "Invalid token." if lang == 'en' else "رمز التحقق غير صالح."
            return Response(json.dumps({
                "status": False,
                "message": message,
                "errors": ["token"],
                "data": None
            }), content_type='application/json', status=401)

        try:
            if user.token_expiry:
                token_expiry_dt = datetime.datetime.strptime(str(user.token_expiry), '%Y-%m-%d %H:%M:%S')
                if token_expiry_dt < datetime.datetime.utcnow():
                    message = "Token expired." if lang == 'en' else "انتهت صلاحية رمز التحقق."
                    return Response(json.dumps({
                        "status": False,
                        "message": message,
                        "errors": ["token_expired"],
                        "data": None
                    }), content_type='application/json', status=401)
        except Exception as e:
            message = "Error validating token." if lang == 'en' else "حدث خطأ أثناء التحقق من الرمز."
            return Response(json.dumps({
                "status": False,
                "message": message,
                "errors": [str(e)],
                "data": None
            }), content_type='application/json', status=500)

        # ✅ نجاح
        message = "Profile fetched successfully." if lang == 'en' else "تم جلب الملف الشخصي بنجاح."
        return Response(json.dumps({
            "status": True,
            "message": message,
            "errors": [],
            "data": {
                "user_id": user.id,
                "name": user.name,
                "email": user.login,
                "phone": user.phone,

            }
        }), content_type='application/json', status=200)

    # =====================================================
    # 🔹 إنشاء حساب جديد (Register)
    # =====================================================
    @http.route('/mobile/register/request', type='http', auth='public', methods=['POST'], csrf=False)
    def register_request(self, **kwargs):
        lang = request.httprequest.headers.get('Language', 'en')
        data = kwargs
        name = data.get('name')
        email = data.get('email')
        phone = data.get('phone')
        country_code = data.get('country_code')  # 👈 إضافة كود الدولة
        password = data.get('password')

        if not name or not password or (not email and not phone):
            message = "Name, password and (email or phone) are required." if lang == 'en' else "الاسم وكلمة المرور و(البريد أو الهاتف) مطلوبة."
            return Response(json.dumps({"status": False, "message": message}), content_type='application/json')

        user_obj = request.env['res.users'].sudo()
        domain = []
        if email and phone:
            domain = ['|', ('login', '=', email), ('phone', '=', phone)]
        elif email:
            domain = [('login', '=', email)]
        else:
            domain = [('phone', '=', phone)]

        existing_user = user_obj.search(domain, limit=1)
        if existing_user:
            message = "User already exists with this email or phone." if lang == 'en' else "يوجد مستخدم بالفعل بهذا البريد الإلكتروني أو رقم الهاتف."
            return Response(json.dumps({"status": False, "message": message}), content_type='application/json')

        # توليد OTP
        otp_code = str(random.randint(100000, 999999))
        expiry = datetime.datetime.utcnow() + datetime.timedelta(minutes=10)

        # حفظ الكود في جدول مؤقت
        request.env['mobile.otp'].sudo().create({
            'name': name ,
            'email': email,
            'phone': phone,
            'country_code': country_code,  # 👈 حفظ كود الدولة
            'otp': otp_code,
            'expiry': expiry,
            'password': password ,
        })

        print(f"OTP for {email or (country_code + phone)}: {otp_code}")

        message = f"OTP sent successfully. {otp_code}" if lang == 'en' else f"تم إرسال رمز التحقق بنجاح. الكود هو {otp_code}"
        return Response(json.dumps({"status": True, "message": message}), content_type='application/json')

    @http.route('/mobile/register/verify', type='http', auth='public', methods=['POST'], csrf=False)
    def register_verify(self, **kwargs):
        lang = request.httprequest.headers.get('Language', 'en').lower()
        otp = kwargs.get('otp')

        # 🔹 تحقق من وجود الـ OTP
        otp_rec = request.env['mobile.otp'].sudo().search([('otp', '=', otp)], limit=1)

        if not otp_rec:
            message = "Invalid or expired OTP." if lang == 'en' else "رمز التحقق غير صحيح أو منتهي الصلاحية."
            return Response(json.dumps({
                "status": False,
                "message": message
            }), content_type='application/json')

        # 🔹 استرجاع البيانات من سجل mobile.otp
        name = otp_rec.name
        email = otp_rec.email
        phone = otp_rec.phone
        country_code = otp_rec.country_code
        password = otp_rec.password

        # 🔹 تحديد login حسب اللي متوفر

        login_value = email or phone
        # 🔹 إنشاء المستخدم
        user = request.env['res.users'].sudo().create({
            'name': name,
             'login' : login_value ,
            'email': email,
            'phone': phone,
            'country_code': country_code,
            'password': password ,
        })

        # 🔹 إنشاء التوكن
        token = secrets.token_hex(32)
        expiry = (datetime.datetime.utcnow() + datetime.timedelta(days=7)).strftime('%Y-%m-%d %H:%M:%S')
        user.sudo().write({'bearer_token': token, 'token_expiry': expiry})

        # 🔹 حذف السجل المؤقت
        otp_rec.unlink()

        message = "Account created successfully." if lang == 'en' else "تم إنشاء الحساب بنجاح."
        return Response(json.dumps({
            "status": True,
            "message": message,
            "data": {
                "user_id": user.id,
                "name": user.name,
                "email": user.email,
                "phone": user.phone,
                "country_code": user.country_code,
                "token": token,
                "token_type": "Bearer"
            }
        }), content_type='application/json', status=201)

    # =====================================================
    # 🔹 تسجيل الدخول بواسطة Google
    # =====================================================
    @http.route('/mobile/google_login', type='http', auth='public', methods=['POST'], csrf=False)
    def google_login(self, **kwargs):
        lang = request.httprequest.headers.get('Language', 'en')

        access_token = kwargs.get('access_token')
        if not access_token:
            message = "Missing Google access token." if lang == 'en' else "رمز Google مفقود."
            return Response(json.dumps({
                "status": False,
                "message": message,
                "errors": ["access_token"],
                "data": None
            }), content_type='application/json', status=400)

        google_url = 'https://www.googleapis.com/oauth2/v3/userinfo'
        try:
            resp = requests.get(google_url, headers={'Authorization': f'Bearer {access_token}'})
        except Exception as e:
            message = "Failed to connect to Google." if lang == 'en' else "فشل الاتصال بـ Google."
            return Response(json.dumps({
                "status": False,
                "message": message,
                "errors": [str(e)],
                "data": None
            }), content_type='application/json', status=500)

        if resp.status_code != 200:
            message = "Invalid Google token." if lang == 'en' else "رمز Google غير صالح."
            return Response(json.dumps({
                "status": False,
                "message": message,
                "errors": ["invalid_token"],
                "data": None
            }), content_type='application/json', status=401)

        gd = resp.json()
        email = gd.get('email')
        name = gd.get('name', 'Google User')

        if not email:
            message = "Email not found in Google data." if lang == 'en' else "لم يتم العثور على البريد الإلكتروني في بيانات Google."
            return Response(json.dumps({
                "status": False,
                "message": message,
                "errors": ["email_missing"],
                "data": None
            }), content_type='application/json', status=400)

        user_obj = request.env['res.users'].sudo()
        user = user_obj.search([('login', '=', email)], limit=1)
        if not user:
            user = user_obj.create({
                'name': name,
                'login': email,
                'email': email,
                'password': secrets.token_hex(8),
            })

        token = secrets.token_hex(32)
        expiry = (datetime.datetime.utcnow() + datetime.timedelta(days=7)).strftime('%Y-%m-%d %H:%M:%S')
        user.sudo().write({
            'bearer_token': token,
            'token_expiry': expiry
        })

        message = "Google login successful." if lang == 'en' else "تم تسجيل الدخول عبر Google بنجاح."
        return Response(json.dumps({
            "status": True,
            "message": message,
            "errors": [],
            "data": {
                "provider": "google",
                "user_id": user.id,
                "name": user.name,
                "email": user.email,
                "token": token,
                "token_type": "Bearer"
            }
        }), content_type='application/json', status=200)

    # =====================================================
    # 🔹 تسجيل الدخول بواسطة Apple
    # =====================================================
    @http.route('/mobile/apple_login', type='http', auth='public', methods=['POST'], csrf=False)
    def apple_login(self, **kwargs):
        # 🔹 اللغة من الهيدر (افتراضي عربي)
        lang = request.httprequest.headers.get('Language', 'ar').lower()

        data = kwargs
        identity_token = data.get('identity_token')
        full_name = data.get('full_name') or ('Apple User' if lang == 'en' else 'مستخدم Apple')

        if not identity_token:
            message = "Missing Apple identity token." if lang == 'en' else "رمز هوية Apple مفقود."
            return self._http_json({'status': 'error', 'message': message, 'data': None}, status=400)

        try:
            # ✅ استخراج kid من الهيدر
            header = jwt.get_unverified_header(identity_token)
            kid = header.get('kid')
            if not kid:
                message = "Invalid token (missing kid)." if lang == 'en' else "رمز غير صالح (معرّف المفتاح مفقود)."
                return self._http_json({'status': 'error', 'message': message, 'data': None}, status=401)

            # ✅ جلب المفتاح العام من أبل
            public_key = get_apple_public_key(kid)
            if not public_key:
                message = "Failed to retrieve Apple public key." if lang == 'en' else "فشل في جلب المفتاح العام من Apple."
                return self._http_json({'status': 'error', 'message': message, 'data': None}, status=500)

            # ✅ التحقق من التوكن
            audience = 'YOUR_APP_BUNDLE_ID'  # ← غيرها بالقيمة الحقيقية عندك
            decoded = jwt.decode(
                identity_token,
                public_key,
                algorithms=['RS256'],
                issuer='https://appleid.apple.com',
                audience=audience
            )

            email = decoded.get('email')
            if not email:
                message = "Email not found in Apple token." if lang == 'en' else "لم يتم العثور على البريد الإلكتروني في رمز Apple."
                return self._http_json({'status': 'error', 'message': message, 'data': None}, status=400)

            # ✅ إنشاء المستخدم أو تسجيل الدخول
            user_obj = request.env['res.users'].sudo()
            user = user_obj.search([('login', '=', email)], limit=1)
            if not user:
                user = user_obj.create({
                    'name': full_name,
                    'login': email,
                    'email': email,
                    'password': secrets.token_hex(8),
                })

            # ✅ توليد توكن جديد
            token = secrets.token_hex(32)
            expiry = (datetime.datetime.utcnow() + datetime.timedelta(days=7)).strftime('%Y-%m-%d %H:%M:%S')
            user.sudo().write({'bearer_token': token, 'token_expiry': expiry})

            message = "Apple login successful." if lang == 'en' else "تم تسجيل الدخول عبر Apple بنجاح."
            return self._http_json({
                'status': 'success',
                'message': message,
                'data': {
                    'provider': 'apple',
                    'user_id': user.id,
                    'name': user.name,
                    'email': user.email,
                    'token': token,
                    'token_type': 'Bearer',
                    'lang': lang
                }
            }, status=200)

        # 🧱 معالجة الأخطاء المختلفة من JWT
        except jwt.ExpiredSignatureError:
            message = "Apple token has expired." if lang == 'en' else "رمز Apple انتهت صلاحيته."
            return self._http_json({'status': 'error', 'message': message, 'data': None}, status=401)

        except jwt.InvalidAudienceError:
            message = "Invalid Apple token audience." if lang == 'en' else "الجهة المستهدفة في رمز Apple غير صالحة."
            return self._http_json({'status': 'error', 'message': message, 'data': None}, status=401)

        except jwt.InvalidIssuerError:
            message = "Invalid Apple token issuer." if lang == 'en' else "مصدر رمز Apple غير صالح."
            return self._http_json({'status': 'error', 'message': message, 'data': None}, status=401)

        except jwt.InvalidSignatureError:
            message = "Invalid Apple token signature." if lang == 'en' else "توقيع رمز Apple غير صالح."
            return self._http_json({'status': 'error', 'message': message, 'data': None}, status=401)

        except Exception as e:
            print(f"[Apple Login] Unexpected error: {e}")
            message = "Internal server error." if lang == 'en' else "حدث خطأ في الخادم."
            return self._http_json({'status': 'error', 'message': message, 'data': None}, status=500)

    # =====================================================
    # 🔹 إعادة تعيين كلمة المرور عبر OTP (إرسال)
    # =====================================================
    def _http_json(self, data, status=200):
        """ Helper method to return JSON responses """
        return Response(json.dumps(data, ensure_ascii=False), content_type='application/json', status=status)

    # 1️⃣ طلب رمز التحقق
    @http.route('/mobile/request_otp', type='http', auth='public', methods=['POST'], csrf=False)
    def request_otp(self, **kwargs):
        lang = request.httprequest.headers.get('lang', 'en').lower()
        email = kwargs.get('email')

        if not email:
            message = "Email is required." if lang == 'en' else "البريد الإلكتروني مطلوب."
            return self._http_json({"status": False, "message": message}, 400)

        user = request.env['res.users'].sudo().search([('login', '=', email)], limit=1)
        if not user:
            message = "User not found." if lang == 'en' else "المستخدم غير موجود."
            return self._http_json({"status": False, "message": message}, 404)

        # إنشاء OTP
        otp = str(random.randint(100000, 999999))
        expiry = fields.Datetime.now() + datetime.timedelta(minutes=10)
        user.sudo().write({'otp_code': otp, 'otp_expiry': expiry})

        # إرسال الإيميل
        subject = "Password Reset OTP" if lang == 'en' else "رمز إعادة تعيين كلمة المرور"
        body = (
            f"<p>Your OTP code is: <b>{otp}</b> (valid for 10 minutes)</p>"
            if lang == 'en' else
            f"<p>رمز التحقق الخاص بك هو: <b>{otp}</b> (صالح لمدة 10 دقائق)</p>"
        )

        mail_values = {
            'subject': subject,
            'body_html': body,
            'email_to': email,
            'email_from': 'odooboot2025@gmail.com'
        }
        request.env['mail.mail'].sudo().create(mail_values).send()

        message = f"OTP sent successfully to your email.{otp}" if lang == 'en' else f"{otp}تم إرسال رمز التحقق إلى بريدك الإلكتروني."
        return self._http_json({
            "status": True,
            "message": message,
            "data": {"email": email, "expires_in": "10 minutes" if lang == 'en' else "10 دقائق"}
        }, 200)

    # 2️⃣ التحقق من الـ OTP
    @http.route('/mobile/verify_otp', type='http', auth='public', methods=['POST'], csrf=False)
    def verify_otp(self, **kwargs):
        lang = request.httprequest.headers.get('lang', 'en').lower()
        email = kwargs.get('email')
        otp = kwargs.get('otp')

        if not email or not otp:
            message = "Email and OTP are required." if lang == 'en' else "البريد الإلكتروني ورمز التحقق مطلوبان."
            return self._http_json({"status": False, "message": message}, 400)

        user = request.env['res.users'].sudo().search([('login', '=', email)], limit=1)
        if not user:
            message = "User not found." if lang == 'en' else "المستخدم غير موجود."
            return self._http_json({"status": False, "message": message}, 404)

        if user.otp_code != otp:
            message = "Invalid OTP." if lang == 'en' else "رمز التحقق غير صحيح."
            return self._http_json({"status": False, "message": message}, 401)

        if fields.Datetime.now() > user.otp_expiry:
            message = "OTP has expired." if lang == 'en' else "انتهت صلاحية رمز التحقق."
            return self._http_json({"status": False, "message": message}, 401)

        message = "OTP verified successfully." if lang == 'en' else "تم التحقق من الرمز بنجاح."
        return self._http_json({"status": True, "message": message, "data": {"email": email}}, 200)

    # 3️⃣ إعادة تعيين كلمة المرور
    @http.route('/mobile/reset_password', type='http', auth='public', methods=['POST'], csrf=False)
    def reset_password(self, **kwargs):
        lang = request.httprequest.headers.get('lang', 'en').lower()
        email = kwargs.get('email')
        otp = kwargs.get('otp')
        new_password = kwargs.get('new_password')

        if not email or not otp or not new_password:
            message = "Email, OTP, and new password are required." if lang == 'en' else "البريد الإلكتروني، الرمز، وكلمة المرور الجديدة مطلوبة."
            return self._http_json({"status": False, "message": message}, 400)

        user = request.env['res.users'].sudo().search([('login', '=', email)], limit=1)
        if not user:
            message = "User not found." if lang == 'en' else "المستخدم غير موجود."
            return self._http_json({"status": False, "message": message}, 404)

        if user.otp_code != otp:
            message = "Invalid OTP." if lang == 'en' else "رمز التحقق غير صحيح."
            return self._http_json({"status": False, "message": message}, 401)

        if fields.Datetime.now() > user.otp_expiry:
            message = "OTP expired." if lang == 'en' else "انتهت صلاحية رمز التحقق."
            return self._http_json({"status": False, "message": message}, 401)

        # تحديث كلمة المرور
        user.sudo().write({'password': new_password, 'otp_code': False, 'otp_expiry': False})

        message = "Password reset successfully." if lang == 'en' else "تم إعادة تعيين كلمة المرور بنجاح."
        return self._http_json({"status": True, "message": message}, 200)

    # =====================================================
    # 📍 إضافة موقع جديد للمستخدم
    # =====================================================
    @http.route('/mobile/add_location', type='http', auth='public', methods=['POST'], csrf=False)
    def add_location(self, **kwargs):
        lang = request.httprequest.headers.get('lang', 'en')
        request.env.context = dict(request.env.context, lang=lang)

        data = kwargs
        token = self._get_bearer_from_headers()

        if not token:
            message = "Missing or invalid token" if lang == 'en' else "الرمز مفقود أو غير صالح"
            return self._http_json({'success': False, 'message': message}, status=401)

        user = request.env['res.users'].sudo().search([('bearer_token', '=', token)], limit=1)
        if not user:
            message = "Invalid token" if lang == 'en' else "رمز الوصول غير صالح"
            return self._http_json({'success': False, 'message': message}, status=401)

        name = data.get('name')
        latitude = data.get('latitude')
        longitude = data.get('longitude')
        area = data.get('area')
        street_name = data.get('street_name')
        building_number = data.get('building_number')
        apartment_number = data.get('apartment_number')

        if not all([name, latitude, longitude]):
            message = "Missing required fields: name, latitude, longitude" if lang == 'en' else "بعض الحقول المطلوبة مفقودة: الاسم أو الإحداثيات"
            return self._http_json({'success': False, 'message': message}, status=400)

        location = request.env['res.user.location'].sudo().create({
            'user_id': user.id,
            'name': name,
            'latitude': latitude,
            'longitude': longitude,
            'area': area,
            'street_name': street_name,
            'building_number': building_number,
            'apartment_number': apartment_number,
        })

        message = "Location added successfully" if lang == 'en' else "تمت إضافة الموقع بنجاح"
        return self._http_json({
            'status': True,
            'message': message,
            'data': {
                'id': location.id,
                'name': location.name,
                'latitude': location.latitude,
                'longitude': location.longitude,
                'area': location.area,
                'street_name': location.street_name,
                'building_number': location.building_number,
                'apartment_number': location.apartment_number,
            }
        })

    # -----------------------------------------------------------------
    # API حذف موقع (Location)
    # -----------------------------------------------------------------
    @http.route('/mobile/location/delete', type='http', auth='public', methods=['POST'], csrf=False)
    def delete_location(self, **kwargs):

            # 1. إعداد اللغة
            simple_lang = request.httprequest.headers.get('lang', 'en').lower()
            lang_map = {'en': 'en_US', 'ar': 'ar_EG'}
            odoo_lang_code = lang_map.get(simple_lang, 'en_US')
            try:
                request.env.context = dict(request.env.context, lang=odoo_lang_code)
            except Exception:
                pass

            # 2. التحقق من التوكن
            token = self._get_bearer_from_headers()
            if not token:
                message = "Missing or invalid token" if simple_lang == 'en' else "الرمز مفقود أو غير صالح"
                return self._http_json({'status': False, 'message': message, 'errors': [], 'data': None}, status=401)

            user = request.env['res.users'].sudo().search([('bearer_token', '=', token)], limit=1)
            if not user:
                message = "Invalid token" if simple_lang == 'en' else "رمز الوصول غير صالح"
                return self._http_json({'status': False, 'message': message, 'errors': [], 'data': None}, status=401)

            # 3. قراءة ID الموقع من الـ Body
            data = kwargs
            try:
                location_id = int(data.get('location_id'))
            except (ValueError, TypeError):
                message = "Location ID is required." if simple_lang == 'en' else "معرّف الموقع (location_id) مطلوب."
                return self._http_json({
                    'status': False,
                    'message': message,
                    'errors': [{'field': 'location_id', 'message': 'Required'}],
                    'data': None
                }, status=400)

            # 4. البحث عن الموقع (مع التأكد من ملكيته للمستخدم)
            location_to_delete = request.env['res.user.location'].sudo().search([
                ('id', '=', location_id),
                ('user_id', '=', user.id)  # 👈 (هذا هو أهم سطر أمان)
            ], limit=1)

            if not location_to_delete:
                message = "Location not found or access denied." if simple_lang == 'en' else "الموقع غير موجود أو لا تملك صلاحية حذفه."
                return self._http_json({
                    'status': False,
                    'message': message,
                    'errors': [{'field': 'location_id', 'message': 'Not Found'}],
                    'data': None
                }, status=404)

            # 5. تنفيذ الحذف
            try:
                location_to_delete.sudo().unlink()

                message = "Location deleted successfully" if simple_lang == 'en' else "تم حذف الموقع بنجاح"
                return self._http_json({
                    'status': True,
                    'message': message,
                    'errors': [],
                    'data': {'deleted_id': location_id}
                })

            except Exception as e:
                _logger.error(f"Failed to delete location: {e}", exc_info=True)
                message = "An error occurred during deletion." if simple_lang == 'en' else "حدث خطأ أثناء الحذف."
                return self._http_json({'status': False, 'message': message, 'errors': [], 'data': None}, status=500)
    # =====================================================
    # 📍 عرض المواقع المسجلة للمستخدم
    # =====================================================
    @http.route('/mobile/get_locations', type='http', auth='public', methods=['GET'], csrf=False)
    def get_locations(self, **kwargs):
        lang = request.httprequest.headers.get('lang', 'en')
        request.env.context = dict(request.env.context, lang=lang)

        token = self._get_bearer_from_headers()
        if not token:
            message = "Missing or invalid token" if lang == 'en' else "الرمز مفقود أو غير صالح"
            return self._http_json({'status': 'error', 'message': message, 'data': None}, status=401)

        user = request.env['res.users'].sudo().search([('bearer_token', '=', token)], limit=1)
        if not user:
            message = "Invalid token" if lang == 'en' else "رمز الوصول غير صالح"
            return self._http_json({'status': 'error', 'message': message, 'data': None}, status=401)

        locations = request.env['res.user.location'].sudo().search([('user_id', '=', user.id)])

        data = [{
            'id': loc.id,
            'name': loc.name,
            'latitude': loc.latitude,
            'longitude': loc.longitude,
            'area': loc.area,
            'street_name': loc.street_name,
            'building_number': loc.building_number,
            'apartment_number': loc.apartment_number,
        } for loc in locations]

        message = (
            f"{len(data)} locations found" if lang == 'en'
            else f"تم العثور على {len(data)} موقع"
        )

        return self._http_json({
            'status': 'true',
            'message': message,
            'data': {
                'count': len(data),
                'locations': data
            }
        }, status=200)

    # =====================================================
    # 🔹 واجهة الداشبورد بعد تسجيل الدخول
    # =====================================================
    @http.route('/mobile/home', type='http', auth='public', methods=['GET'], csrf=False)
    def mobile_dashboard(self, **kwargs):

        # --- 👇 بداية التعديل ---

        # 1. احصل على كود اللغة البسيط من الهيدر (مثل 'en' أو 'ar')
        simple_lang = request.httprequest.headers.get('lang', 'en').lower()

        # 2. قم بتعريف الأكواد الكاملة المثبتة في Odoo
        #    !! (مهم) تأكد أن هذه الأكواد صحيحة ومثبتة في Odoo -> Settings -> Languages
        lang_map = {
            'en': 'en_US',  # أو 'en_GB'
            'ar': 'ar_EG',  # أو 'ar_SY', 'ar_SA'
        }

        # 3. احصل على كود Odoo المطابق، مع قيمة افتراضية 'en_US'
        odoo_lang_code = lang_map.get(simple_lang, 'en_US')

        # 4. اضبط سياق Odoo باستخدام الكود الكامل (المُعدل)
        try:
            request.env.context = dict(request.env.context, lang=odoo_lang_code)
        except Exception as e:
            _logger.error(f"Invalid language code configuration. Failed to set lang='{odoo_lang_code}'. Error: {e}")
            # هذا خطأ في الخادم (الإعدادات) وليس خطأ من المستخدم
            return self._http_json({'status': 'error', 'message': 'Server language configuration error.'}, status=500)

        # --- 👆 نهاية التعديل ---

        token = self._get_bearer_from_headers()
        if not token:
            # 5. استخدم الكود البسيط (simple_lang) لرسائلك المخصصة
            message = "Missing or invalid token" if simple_lang == 'en' else "الرمز مفقود أو غير صالح"
            return self._http_json({'status': 'error', 'message': message, 'data': None}, status=401)

        user = request.env['res.users'].sudo().search([('bearer_token', '=', token)], limit=1)
        if not user:
            # استخدم simple_lang هنا
            message = "Invalid token" if simple_lang == 'en' else "رمز الوصول غير صالح"
            return self._http_json({'status': 'error', 'message': message, 'data': None}, status=401)

        # ✅ تحقق من انتهاء صلاحية التوكن
        try:
            # (لا حاجة لتحويل str، الحقل هو Datetime)
            if user.token_expiry and user.token_expiry < datetime.datetime.utcnow():
                message = "Token expired" if simple_lang == 'en' else "انتهت صلاحية رمز الدخول"
                return self._http_json({'status': 'error', 'message': message, 'data': None}, status=401)
        except Exception as e:
            _logger.warning(f"Error checking token expiry: {e}")
            pass  # تجاهل الخطأ واستمر

        # ✅ جلب الأقسام (الفئات)
        # استخدم .with_context() لضمان ترجمة الأسماء
        categories = request.env['product.public.category'].sudo().with_context(lang=odoo_lang_code).search([])
        categories_data = [{
            'id': cat.id,
            'name': cat.name,  # سيتم ترجمته تلقائياً بفضل السياق
            'parent_id': cat.parent_id.id if cat.parent_id else False,
            'image_url': f'/web/image/product.public.category/{cat.id}/image_1920' if cat.image_1920 else None
        } for cat in categories]

        # ✅ الإحصاءات
        products_count = request.env['product.template'].sudo().search_count([])
        sellers_count = request.env['res.partner'].sudo().search_count(
            [('is_seller', '=', True)])  # تأكد من وجود هذا الحقل

        message = "Home data retrieved successfully" if simple_lang == 'en' else "تم جلب بيانات الصفحة الرئيسية بنجاح"

        return self._http_json({
            'status': 'true',  # 👈 (تم إصلاح الخطأ الإملائي: 'ture' -> 'true')
            'message': message,
            'errors': [],  # (إضافة هذا بناءً على طلبك السابق)
            'data': {
                'user': {
                    'id': user.id,
                    'name': user.name,
                    'email': user.email,
                    'phone': user.phone,
                },
                'stats': {
                    'products_count': products_count,
                    'sellers_count': sellers_count,
                    'categories_count': len(categories),
                },
                'categories': categories_data,
            }
        }, status=200)
    # =====================================================
    # 🔹 شركئنا
    # =====================================================
    @http.route('/mobile/our_partners', type='http', auth='public', methods=['GET'], csrf=False)
    def get_our_partners(self, **kwargs):
        # 1. احصل على كود اللغة البسيط
        simple_lang = request.httprequest.headers.get('lang', 'en').lower()

        # 2. تعريف الأكواد الكاملة
        lang_map = {
            'en': 'en_US',
            'ar': 'ar_EG',  # (أو ar_SY حسب إعداداتك)
        }

        # 3. احصل على كود Odoo المطابق
        odoo_lang_code = lang_map.get(simple_lang, 'en_US')

        # 4. اضبط سياق Odoo
        try:
            request.env.context = dict(request.env.context, lang=odoo_lang_code)
        except Exception as e:
            _logger.error(f"Invalid language code configuration. Failed to set lang='{odoo_lang_code}'. Error: {e}")
            # 🔹 (تعديل) استخدام النمط الموحد للخطأ
            return self._http_json({
                'status': False,
                'message': 'Server language configuration error.',
                'errors': [{'field': 'general', 'message': str(e)}],
                'data': None
            }, status=500)

        # 🔹 (تعديل) استخدام with_context لتطبيق اللغة على الحقول المترجمة
        partners = request.env['our.partner'].sudo().with_context(lang=odoo_lang_code).search(
            [('active', '=', True)],
            order='sequence asc'
        )

        data = []
        for rec in partners:
            # 🔹 (تعديل) استخدام 'image_url' بدلاً من 'image' base64
            # هذا أفضل بكثير لأداء التطبيق
            image_url = f'/web/image/our.partner/{rec.id}/image' if rec.image else None

            data.append({
                'id': rec.id,
                'partner_name': rec.partner_id.name,  # يفترض أن 'partner_id' هو حقل Many2one
                'description': rec.description or '',  # سيتم ترجمته بفضل with_context
                'phone': rec.partner_id.phone or '',
                'email': rec.partner_id.email or '',
                'image_url': image_url,  # 🔹 تم التغيير هنا
            })

        message = "Partners retrieved successfully" if simple_lang == 'en' else "تم جلب الشركاء بنجاح"

        # 🔹 (تعديل) استخدام دالة _http_json والنمط الموحد
        return self._http_json({
            'status': True,  # 🔹 تم إصلاح الخطأ الإملائي (كان 'ture')
            'message': message,
            'errors': [],  # 🔹 تمت إضافة 'errors'
            'data': data
        }, status=200)

    def _http_json(self, data, status=200):
            """
            دالة مساعدة لإنشاء رد HTTP بصيغة JSON
            """
            return Response(
                json.dumps(data, ensure_ascii=False),
                content_type='application/json',
                status=status
            )

    def _get_bearer_from_headers(self):
            """
            دالة مساعدة لقراءة التوكن من الهيدر
            Authorization: Bearer <token>
            """
            auth_header = request.httprequest.headers.get('Authorization')
            if not auth_header:
                return None

            parts = auth_header.split()
            if len(parts) != 2 or parts[0].lower() != 'bearer':
                return None

            return parts[1]  # <token>

     # -----------------------------------------------------------------
     # API جلب المنتجات (النسخة النهائية مع الفلاتر)
     # -----------------------------------------------------------------

    @http.route('/mobile/products', type='http', auth='public', methods=['POST'], csrf=False)
    def get_products_with_filters(self, **kwargs):

            # 1. إعداد اللغة
            simple_lang = request.httprequest.headers.get('lang', 'en').lower()
            lang_map = {'en': 'en_US', 'ar': 'ar_EG'}
            odoo_lang_code = lang_map.get(simple_lang, 'en_US')

            try:
                request.env.context = dict(request.env.context, lang=odoo_lang_code)
            except Exception as e:
                _logger.error(f"Invalid language code config: {e}")
                message = 'Server language configuration error.' if simple_lang == 'en' else 'خطأ في إعدادات اللغة بالخادم.'
                return self._http_json({
                    'status': False, 'message': message,
                    'errors': [{'field': 'general', 'message': str(e)}], 'data': None
                }, status=500)

            # -----------------------------------------------------------------
            # 2. (جديد) التحقق من التوكن (Token) أولاً
            # -----------------------------------------------------------------
            token = self._get_bearer_from_headers()
            if not token:
                message = "Missing or invalid token" if simple_lang == 'en' else "الرمز مفقود أو غير صالح"
                return self._http_json({
                    'status': False, 'message': message, 'errors': [], 'data': None
                }, status=401)  # 401 Unauthorized

            user = request.env['res.users'].sudo().search([('bearer_token', '=', token)], limit=1)
            if not user:
                message = "Invalid token" if simple_lang == 'en' else "رمز الوصول غير صالح"
                return self._http_json({
                    'status': False, 'message': message, 'errors': [], 'data': None
                }, status=401)

            # (اختياري) التحقق من انتهاء صلاحية التوكن
            if user.token_expiry and user.token_expiry < datetime.datetime.utcnow():
                message = "Token expired" if simple_lang == 'en' else "انتهت صلاحية رمز الدخول"
                return self._http_json({
                    'status': False, 'message': message, 'errors': [], 'data': None
                }, status=401)

            # -----------------------------------------------------------------
            # 3. (تعديل) قراءة البارامترات من 'kwargs' (الذي يمثل 'x-www-form-urlencoded')
            # -----------------------------------------------------------------
            data = kwargs  # kwargs الآن يمثل الـ Body
            try:
                category_id = int(data.get('category_id', 0)) or None
                brands_str = data.get('brands')  # نص مثل "Samsung,Sony"
                sort_by = data.get('sort_by', 'newest')
                page = int(data.get('page', 1))
                limit = int(data.get('limit', 20))
                offset = (page - 1) * limit

            except ValueError:
                message = "Invalid parameter type (e.g., category_id, page, limit must be numbers)." if simple_lang == 'en' else "نوع البارامتر غير صالح (مثل: category_id, page, limit يجب أن تكون أرقاماً)."
                return self._http_json({
                    'status': False, 'message': message,
                    'errors': [], 'data': None
                }, status=400)  # 400 Bad Request

            # 4. بناء الـ Domain (شروط البحث)
            domain = [('sale_ok', '=', True)]
            if category_id:
                domain.append(('public_categ_ids', 'child_of', category_id))

            # (نفس كود فلترة البراندات)
            if brands_str:
                try:
                    brand_list = brands_str.split(',')
                    brand_attr = request.env['product.attribute'].sudo().search([('name', '=', 'Brand')], limit=1)
                    if brand_attr:
                        brand_value_ids = request.env['product.attribute.value'].sudo().search([
                            ('attribute_id', '=', brand_attr.id),
                            ('name', 'in', brand_list)
                        ]).ids
                        if brand_value_ids:
                            domain.append(('attribute_line_ids.value_ids', 'in', brand_value_ids))
                except Exception as e:
                    _logger.warning(f"Error processing brand filter: {e}")

            # 5. بناء شروط الترتيب (Order)
            order_map = {
                'low_price': 'list_price asc',
                'highest_rate': 'rating_avg desc',
                'most_popular': 'sales_count desc',
                'newest': 'create_date desc',
            }
            order = order_map.get(sort_by, 'create_date desc')

            # 6. البحث عن المنتجات
            Product = request.env['product.template'].sudo().with_context(lang=odoo_lang_code)
            total_items = Product.search_count(domain)
            products = Product.search(domain, order=order, limit=limit, offset=offset)

            # 7. تجهيز بيانات المنتجات
            products_data = []
            for prod in products:
                products_data.append({
                    'id': prod.id,
                    'name': prod.name,
                    'list_price': prod.list_price,
                    'price': prod.price,
                    'image_url': f'/web/image/product.template/{prod.id}/image_512',
                    'rating_avg': getattr(prod, 'rating_avg', 0),
                    'rating_count': getattr(prod, 'rating_count', 0),
                })

            # 8. تجهيز بيانات الـ Pagination
            pagination_data = {
                'total_items': total_items,
                'per_page': limit,
                'current_page': page,
                'total_pages': math.ceil(total_items / limit),
            }

            # 9. جلب الفلاتر المتاحة
            # (نفس كود جلب الأبناء والبراندات)
            child_domain = [('parent_id', '=', category_id)] if category_id else [('parent_id', '=', False)]
            children_categories = request.env['product.public.category'].sudo().with_context(
                lang=odoo_lang_code).search(
                child_domain,
                order='sequence asc'
            )
            sub_categories_data = [{'id': cat.id, 'name': cat.name} for cat in children_categories]

            brands_data = []
            try:
                base_product_domain = [('sale_ok', '=', True)]
                if category_id:
                    base_product_domain.append(('public_categ_ids', 'child_of', category_id))
                all_products_in_category = request.env['product.template'].sudo().search(base_product_domain)
                brand_attr = request.env['product.attribute'].sudo().search([('name', '=', 'Brand')], limit=1)
                if brand_attr and all_products_in_category:
                    attr_lines = all_products_in_category.mapped('attribute_line_ids').filtered(
                        lambda line: line.attribute_id.id == brand_attr.id
                    )
                    brand_value_ids = attr_lines.mapped('value_ids').ids
                    brand_values = request.env['product.attribute.value'].sudo().with_context(
                        lang=odoo_lang_code).search([('id', 'in', brand_value_ids)])
                    brands_data = [{'id': val.id, 'name': val.name} for val in brand_values]
            except Exception as e:
                _logger.warning(f"Could not fetch available brands: {e}")

            # 10. إرسال الرد النهائي (مترجم)
            message = "Products and filters retrieved successfully" if simple_lang == 'en' else "تم جلب المنتجات والفلاتر بنجاح"

            return self._http_json({
                'status': True,
                'message': message,
                'errors': [],
                'data': {
                    'products': products_data,
                    'pagination': pagination_data,
                    'available_filters': {
                        'sub_categories': sub_categories_data,
                        'brands': brands_data
                    }
                }
            }, status=200)
            # -----------------------------------------------------------------
            # API جلب تفاصيل منتج واحد
            # -----------------------------------------------------------------

    # -----------------------------------------------------------------
    # API جلب تفاصيل منتج واحد
    # -----------------------------------------------------------------
    def _http_json(self, data, status=200):
        """
        دالة مساعدة لإنشاء رد HTTP بصيغة JSON
        """
        return Response(
            json.dumps(data, ensure_ascii=False),
            content_type='application/json',
            status=status
        )

    def _get_bearer_from_headers(self):
        """
        دالة مساعدة لقراءة التوكن من الهيدر
        Authorization: Bearer <token>
        """
        auth_header = request.httprequest.headers.get('Authorization')
        if not auth_header:
            return None

        parts = auth_header.split()
        if len(parts) != 2 or parts[0].lower() != 'bearer':
            return None

        return parts[1]  # <token>

    # -----------------------------------------------------------------
    # (هنا يمكنك وضع الدوال الأخرى مثل get_products_with_filters)
    # ...
    # -----------------------------------------------------------------

    # -----------------------------------------------------------------
    # API جلب تفاصيل منتج واحد (النسخة الكاملة والمعدلة)
    # -----------------------------------------------------------------
    @http.route('/mobile/product/detail', type='http', auth='public', methods=['POST'], csrf=False)
    def get_product_detail(self, **kwargs):

        # 1. إعداد اللغة (سليم)
        simple_lang = request.httprequest.headers.get('lang', 'en').lower()
        lang_map = {'en': 'en_US', 'ar': 'ar_EG'}
        odoo_lang_code = lang_map.get(simple_lang, 'en_US')

        try:
            request.env.context = dict(request.env.context, lang=odoo_lang_code)
        except Exception as e:
            _logger.error(f"Invalid language code config: {e}")
            message = 'Server language configuration error.' if simple_lang == 'en' else 'خطأ في إعدادات اللغة بالخادم.'
            return self._http_json({
                'status': False, 'message': message,
                'errors': [{'field': 'general', 'message': str(e)}], 'data': None
            }, status=500)

        # 2. التحقق من التوكن (سليم)
        token = self._get_bearer_from_headers()
        if not token:
            message = "Missing or invalid token" if simple_lang == 'en' else "الرمز مفقود أو غير صالح"
            return self._http_json({
                'status': False, 'message': message, 'errors': [], 'data': None
            }, status=401)

        user = request.env['res.users'].sudo().search([('bearer_token', '=', token)], limit=1)
        if not user:
            message = "Invalid token" if simple_lang == 'en' else "رمز الوصول غير صالح"
            return self._http_json({
                'status': False, 'message': message, 'errors': [], 'data': None
            }, status=401)

        if user.token_expiry and user.token_expiry < datetime.datetime.utcnow():
            message = "Token expired" if simple_lang == 'en' else "انتهت صلاحية رمز الدخول"
            return self._http_json({
                'status': False, 'message': message, 'errors': [], 'data': None
            }, status=401)

        # 3. قراءة 'product_id' من الـ Body (سليم)
        data = kwargs
        try:
            product_id = int(data.get('product_id'))
        except (ValueError, TypeError):
            message = "Product ID is required and must be a number." if simple_lang == 'en' else "معرّف المنتج (product_id) مطلوب ويجب أن يكون رقماً."
            return self._http_json({
                'status': False, 'message': message,
                'errors': [{'field': 'product_id', 'message': message}], 'data': None
            }, status=400)

        # 4. البحث عن المنتج (سليم)
        ProductTemplate = request.env['product.template'].sudo().with_context(lang=odoo_lang_code)
        product = ProductTemplate.search([('id', '=', product_id)], limit=1)

        if not product:
            message = "Product not found." if simple_lang == 'en' else "المنتج غير موجود."
            return self._http_json({
                'status': False, 'message': message,
                'errors': [{'field': 'product_id', 'message': message}], 'data': None
            }, status=404)

        # 5. تجميع بيانات المنتج للرد

        # 5.1 جلب كل الصور (سليم)
        image_urls = []
        if product.image_1920:
            image_urls.append(f'/web/image/product.template/{product.id}/image_1024')
        for img in product.product_template_image_ids:
            image_urls.append(f'/web/image/product.image/{img.id}/image_1024')

        if not image_urls:
            image_urls.append('/web/image/placeholder.png')

        # 5.2 جلب خيارات الوحدة (Variants) (سليم)
        variants_data = []
        for variant in product.product_variant_ids:
            variant_name_parts = variant.product_template_attribute_value_ids.mapped('name')
            variant_name = ", ".join(variant_name_parts)

            variants_data.append({
                'id': variant.id,
                'name': variant_name or product.name,
                'price': variant.lst_price,
                'list_price': product.list_price,
            })

        # 5.3 جلب قواعد الكمية (Min/Max) (سليم)
        quantity_rules = {
            'min_qty': getattr(product, 'x_min_qty', 1),
            'max_qty': getattr(product, 'x_max_qty', 100),
            'unit_name': product.uom_id.name if product.uom_id else ''
        }

        # 5.4 التحقق من قائمة الرغبات (Wishlist) (سليم)
        is_in_wishlist = False
        if 'product.wishlist' in request.env and user.partner_id:
            wishlist_model = request.env['product.wishlist'].sudo()
            is_in_wishlist = bool(wishlist_model.search([
                ('product_id', 'in', product.product_variant_ids.ids),
                ('partner_id', '=', user.partner_id.id)
            ], limit=1))

        # ----------------------------------------------------
        # 6. تجميع الرد النهائي (!! تم الإصلاح هنا !!)
        # ----------------------------------------------------
        data = {
            'id': product.id,
            'name': product.name,
            'image_urls': image_urls,
            'rating_avg': getattr(product, 'rating_avg', 0),
            'rating_count': getattr(product, 'rating_count', 0),
            'description': product.description_sale or product.description or '',

            # 👇 (الإصلاح: كان 'product.price')
            'price': product.list_price,  # 👈 (ده السعر الأساسي)
            'list_price': product.list_price,
            'currency': product.currency_id.name if product.currency_id else '',
            'price_unit_label': product.uom_id.name if product.uom_id else '',

            'variants': variants_data,
            'quantity_rules': quantity_rules,
            'is_in_wishlist': is_in_wishlist
        }

        message = "Product details retrieved successfully" if simple_lang == 'en' else "تم جلب تفاصيل المنتج بنجاح"

        return self._http_json({
            'status': True,
            'message': message,
            'errors': [],
            'data': data
        }, status=200)
     # -----------------------------------------------------------------
     # API إضافة منتج إلى السلة
     # -----------------------------------------------------------------
    @http.route('/mobile/cart/add', type='http', auth='public', methods=['POST'], csrf=False)
    def add_to_cart(self, **kwargs):

            # 1. إعداد اللغة
            simple_lang = request.httprequest.headers.get('lang', 'en').lower()
            lang_map = {'en': 'en_US', 'ar': 'ar_EG'}
            odoo_lang_code = lang_map.get(simple_lang, 'en_US')

            try:
                request.env.context = dict(request.env.context, lang=odoo_lang_code)
            except Exception as e:
                _logger.error(f"Invalid language code config: {e}")
                message = 'Server language configuration error.' if simple_lang == 'en' else 'خطأ في إعدادات اللغة بالخادم.'
                return self._http_json({
                    'status': False, 'message': message,
                    'errors': [{'field': 'general', 'message': str(e)}], 'data': None
                }, status=500)

            # 2. التحقق من التوكن (إجباري للإضافة للسلة)
            token = self._get_bearer_from_headers()
            if not token:
                message = "Authentication required." if simple_lang == 'en' else "يرجى تسجيل الدخول أولاً."
                return self._http_json({
                    'status': False, 'message': message, 'errors': [], 'data': None
                }, status=401)  # 401 Unauthorized

            user = request.env['res.users'].sudo().search([('bearer_token', '=', token)], limit=1)
            if not user or not user.partner_id:
                message = "Invalid token or user." if simple_lang == 'en' else "رمز الدخول غير صالح أو المستخدم غير موجود."
                return self._http_json({
                    'status': False, 'message': message, 'errors': [], 'data': None
                }, status=401)

            # 3. قراءة المدخلات من الـ Body
            data = kwargs
            try:
                # (مهم جداً) الـ ID هنا هو ID المتغير (product.product)
                # وليس ID المنتج الرئيسي (product.template)
                product_variant_id = int(data.get('product_id'))
                add_qty = int(data.get('qty', 1))

                if add_qty <= 0:
                    add_qty = 1

            except (ValueError, TypeError):
                message = "Product ID and Quantity are required." if simple_lang == 'en' else "معرّف المنتج والكمية مطلوبان."
                return self._http_json({
                    'status': False, 'message': message,
                    'errors': [], 'data': None
                }, status=400)  # 400 Bad Request

            # 4. التحقق من وجود المنتج (المتغير)
            Product = request.env['product.product'].sudo()
            product = Product.search([('id', '=', product_variant_id)], limit=1)
            if not product:
                message = "Product variant not found." if simple_lang == 'en' else "هذا المنتج (المتغير) غير موجود."
                return self._http_json({
                    'status': False, 'message': message,
                    'errors': [{'field': 'product_id', 'message': message}], 'data': None
                }, status=404)  # 404 Not Found

            # 5. البحث عن سلة المستخدم الحالية (أو إنشاء واحدة جديدة)
            SaleOrder = request.env['sale.order'].sudo()
            partner = user.partner_id

            # ابحث عن سلة "مفتوحة" (draft) لهذا المستخدم
            cart = SaleOrder.search([
                ('partner_id', '=', partner.id),
                ('state', '=', 'draft')
            ], limit=1, order='date_order desc')

            if not cart:
                # لو مفيش سلة، أنشئ واحدة جديدة
                pricelist_id = partner.property_product_pricelist and partner.property_product_pricelist.id
                cart = SaleOrder.create({
                    'partner_id': partner.id,
                    'pricelist_id': pricelist_id,
                })

            # 6. إضافة المنتج للسلة (أو تحديث الكمية)
            SaleOrderLine = request.env['sale.order.line'].sudo()

            # ابحث عن السطر الذي يحتوي على هذا المنتج (المتغير) في السلة
            line = cart.order_line.filtered(lambda l: l.product_id.id == product_variant_id)

            try:
                if line:
                    # إذا كان المنتج موجوداً، قم بزيادة الكمية
                    new_qty = line.product_uom_qty + add_qty
                    line.sudo().write({'product_uom_qty': new_qty})
                else:
                    # إذا كان المنتج جديداً، أنشئ سطراً جديداً
                    # Odoo سيتولى حساب السعر والضريبة تلقائياً
                    new_line = SaleOrderLine.create({
                        'order_id': cart.id,
                        'product_id': product_variant_id,
                        'product_uom_qty': add_qty,
                    })

                # 7. حساب إجمالي عدد المنتجات في السلة
                # (نحسب عدد السطور الفريدة، وليس إجمالي الكمية)
                cart_item_count = len(cart.order_line)

                message = "Product added to cart." if simple_lang == 'en' else "تمت إضافة المنتج إلى السلة بنجاح."

                return self._http_json({
                    'status': True,
                    'message': message,
                    'errors': [],
                    'data': {
                        'cart_item_count': cart_item_count,  # 👈 هذا الرقم يظهر على أيقونة السلة
                        'order_id': cart.id
                    }
                }, status=200)

            except Exception as e:
                _logger.error(f"Failed to add to cart: {e}", exc_info=True)
                message = "An error occurred while adding to cart." if simple_lang == 'en' else "حدث خطأ أثناء الإضافة إلى السلة."
                return self._http_json({
                    'status': False, 'message': message,
                    'errors': [{'field': 'general', 'message': str(e)}], 'data': None
                }, status=500)

    # -----------------------------------------------------------------
    # API جلب محتويات سلة المستخدم
    # -----------------------------------------------------------------

    @http.route('/mobile/cart/get', type='http', auth='public', methods=['POST'], csrf=False)
    def get_cart_details(self, **kwargs):

        # 1. إعداد اللغة
        simple_lang = request.httprequest.headers.get('lang', 'en').lower()
        lang_map = {'en': 'en_US', 'ar': 'ar_EG'}
        odoo_lang_code = lang_map.get(simple_lang, 'en_US')

        try:
            request.env.context = dict(request.env.context, lang=odoo_lang_code)
        except Exception as e:
            _logger.error(f"Invalid language code config: {e}")
            message = 'Server language configuration error.' if simple_lang == 'en' else 'خطأ في إعدادات اللغة بالخادم.'
            return self._http_json({
                'status': False, 'message': message,
                'errors': [{'field': 'general', 'message': str(e)}], 'data': None
            }, status=500)

        # 2. التحقق من التوكن (إجباري)
        token = self._get_bearer_from_headers()
        if not token:
            message = "Authentication required." if simple_lang == 'en' else "يرجى تسجيل الدخول أولاً."
            return self._http_json({
                'status': False, 'message': message, 'errors': [], 'data': None
            }, status=401)

        user = request.env['res.users'].sudo().search([('bearer_token', '=', token)], limit=1)
        if not user or not user.partner_id:
            message = "Invalid token or user." if simple_lang == 'en' else "رمز الدخول غير صالح أو المستخدم غير موجود."
            return self._http_json({
                'status': False, 'message': message, 'errors': [], 'data': None
            }, status=401)

        # 3. البحث عن سلة المستخدم الحالية
        SaleOrder = request.env['sale.order'].sudo().with_context(lang=odoo_lang_code)
        partner = user.partner_id

        cart = SaleOrder.search([
            ('partner_id', '=', partner.id),
            ('state', '=', 'draft')
        ], limit=1, order='date_order desc')

        cart_lines_data = []
        if cart:
            # 4. إذا وجدت سلة، قم بتجميع بيانات السطور
            for line in cart.order_line:
                product = line.product_id
                cart_lines_data.append({
                    'line_id': line.id,  # 👈 (مهم للحذف أو التحديث لاحقاً)
                    'product_id': product.id,
                    'product_name': product.name,
                    'product_image_url': f'/web/image/product.product/{product.id}/image_256',
                    'qty': line.product_uom_qty,
                    'unit_name': line.product_uom.name,
                    'price_unit': line.price_unit,  # سعر الوحدة
                    'price_subtotal': line.price_subtotal,  # الإجمالي الفرعي للسطر
                })

            # 5. تجميع بيانات الإجماليات
            cart_data = {
                'order_id': cart.id,
                'lines': cart_lines_data,
                'currency': cart.currency_id.name if cart.currency_id else '',
                'amount_untaxed': cart.amount_untaxed,
                'amount_tax': cart.amount_tax,
                'amount_total': cart.amount_total,
                'cart_item_count': len(cart.order_line),  # عدد أنواع المنتجات
            }
            message = "Cart details retrieved successfully." if simple_lang == 'en' else "تم جلب بيانات السلة بنجاح."
            status = True
            http_status = 200

        else:
            # 6. إذا لم توجد سلة
            cart_data = {
                'order_id': None,
                'lines': [],
                'currency': '',
                'amount_untaxed': 0,
                'amount_tax': 0,
                'amount_total': 0,
                'cart_item_count': 0,
            }
            message = "Cart is empty." if simple_lang == 'en' else "سلة المشتريات فارغة."
            status = True  # (الطلب نجح، ولكن السلة فارغة)
            http_status = 200

        # 7. إرسال الرد
        return self._http_json({
            'status': status,
            'message': message,
            'errors': [],
            'data': cart_data
        }, status=http_status)

    #change qaty تعديل الكمية داخل السلة
    def _get_cart_data_for_user(self, user, lang_code):
        """
        دالة مساعدة داخلية: تبحث عن سلة المستخدم وتجهز بياناتها للرد.
        """
        SaleOrder = request.env['sale.order'].sudo().with_context(lang=lang_code)
        partner = user.partner_id

        cart = SaleOrder.search([
            ('partner_id', '=', partner.id),
            ('state', '=', 'draft')
        ], limit=1, order='date_order desc')

        cart_lines_data = []
        if cart:
            for line in cart.order_line:
                product = line.product_id
                cart_lines_data.append({
                    'line_id': line.id,
                    'product_id': product.id,
                    'product_name': product.name,
                    'product_image_url': f'/web/image/product.product/{product.id}/image_256',
                    'qty': line.product_uom_qty,
                    'unit_name': line.product_uom.name,
                    'price_unit': line.price_unit,
                    'price_subtotal': line.price_subtotal,
                })

            cart_data = {
                'order_id': cart.id,
                'lines': cart_lines_data,
                'currency': cart.currency_id.name if cart.currency_id else '',
                'amount_untaxed': cart.amount_untaxed,
                'amount_tax': cart.amount_tax,
                'amount_total': cart.amount_total,
                'cart_item_count': len(cart.order_line),
            }
            message_key = "Cart details retrieved successfully."
            status = 200

        else:
            cart_data = {
                'order_id': None, 'lines': [], 'currency': '',
                'amount_untaxed': 0, 'amount_tax': 0, 'amount_total': 0,
                'cart_item_count': 0,
            }
            message_key = "Cart is empty."
            status = 200

        # ترجمة الرسالة
        simple_lang = 'ar' if lang_code != 'en_US' else 'en'
        messages = {
            'en': {
                "Cart details retrieved successfully.": "Cart details retrieved successfully.",
                "Cart is empty.": "Cart is empty.",
                "Cart updated successfully.": "Cart updated successfully.",
                "Item removed from cart.": "Item removed from cart.",
            },
            'ar': {
                "Cart details retrieved successfully.": "تم جلب بيانات السلة بنجاح.",
                "Cart is empty.": "سلة المشتريات فارغة.",
                "Cart updated successfully.": "تم تحديث السلة بنجاح.",
                "Item removed from cart.": "تم حذف المنتج من السلة.",
            }
        }
        message = messages[simple_lang].get(message_key, message_key)

        return message, cart_data, status

    # تعديل الكمية
    @http.route('/mobile/cart/update', type='http', auth='public', methods=['POST'], csrf=False)
    def update_cart_item(self, **kwargs):

        # 1. إعداد اللغة
        simple_lang = request.httprequest.headers.get('lang', 'en').lower()
        lang_map = {'en': 'en_US', 'ar': 'ar_EG'}
        odoo_lang_code = lang_map.get(simple_lang, 'en_US')

        try:
            request.env.context = dict(request.env.context, lang=odoo_lang_code)
        except Exception as e:
            # ... (كود خطأ اللغة) ...
            message = 'Server language configuration error.' if simple_lang == 'en' else 'خطأ في إعدادات اللغة بالخادم.'
            return self._http_json({'status': False, 'message': message, 'errors': [], 'data': None}, status=500)

        # 2. التحقق من التوكن
        token = self._get_bearer_from_headers()
        user = request.env['res.users'].sudo().search([('bearer_token', '=', token)], limit=1)
        if not user or not user.partner_id:
            message = "Invalid token or user." if simple_lang == 'en' else "رمز الدخول غير صالح أو المستخدم غير موجود."
            return self._http_json({'status': False, 'message': message, 'errors': [], 'data': None}, status=401)

        # 3. قراءة المدخلات
        data = kwargs
        try:
            line_id = int(data.get('line_id'))
            new_qty = int(data.get('qty'))  # الكمية الجديدة (وليس الإضافة)

        except (ValueError, TypeError):
            message = "Line ID and Quantity are required." if simple_lang == 'en' else "معرّف السطر والكمية مطلوبان."
            return self._http_json({'status': False, 'message': message, 'errors': [], 'data': None}, status=400)

        # 4. البحث عن السلة والسطر (مع تأمين)
        SaleOrder = request.env['sale.order'].sudo()
        cart = SaleOrder.search([
            ('partner_id', '=', user.partner_id.id),
            ('state', '=', 'draft')
        ], limit=1)

        line = request.env['sale.order.line'].sudo().search([
            ('id', '=', line_id),
            ('order_id', '=', cart.id)  # (مهم) تأكد أن السطر ده في سلة المستخدم ده
        ], limit=1)

        if not line:
            message = "Item not found in your cart." if simple_lang == 'en' else "المنتج غير موجود في سلتك."
            return self._http_json({'status': False, 'message': message, 'errors': [], 'data': None}, status=404)

        # 5. تنفيذ التحديث
        try:
            if new_qty <= 0:
                # إذا الكمية 0 أو أقل، احذف السطر
                line.sudo().unlink()
                final_message_key = "Item removed from cart."
            else:
                # لو الكمية أكبر، حدثها
                line.sudo().write({'product_uom_qty': new_qty})
                final_message_key = "Cart updated successfully."

            # 6. جلب بيانات السلة المحدثة (باستخدام الدالة المساعدة)
            _msg, cart_data, _status = self._get_cart_data_for_user(user, odoo_lang_code)

            # (نستخدم الرسالة الخاصة بالتحديث وليس الجلب)
            final_message = "Cart updated successfully." if simple_lang == 'en' else "تم تحديث السلة بنجاح."
            if final_message_key == "Item removed from cart.":
                final_message = "Item removed from cart." if simple_lang == 'en' else "تم حذف المنتج من السلة."

            return self._http_json({
                'status': True,
                'message': final_message,
                'errors': [],
                'data': cart_data  # إرجاع السلة المحدثة بالكامل
            }, status=200)

        except Exception as e:
            _logger.error(f"Failed to update cart: {e}", exc_info=True)
            message = "An error occurred while updating cart." if simple_lang == 'en' else "حدث خطأ أثناء تحديث السلة."
            return self._http_json({'status': False, 'message': message, 'errors': [], 'data': None}, status=500)



    #حذف من السلة
    @http.route('/mobile/cart/delete', type='http', auth='public', methods=['POST'], csrf=False)
    def delete_cart_item(self, **kwargs):

        # 1. إعداد اللغة
        simple_lang = request.httprequest.headers.get('lang', 'en').lower()
        lang_map = {'en': 'en_US', 'ar': 'ar_EG'}
        odoo_lang_code = lang_map.get(simple_lang, 'en_US')

        try:
            request.env.context = dict(request.env.context, lang=odoo_lang_code)
        except Exception as e:
            # ... (كود خطأ اللغة) ...
            message = 'Server language configuration error.' if simple_lang == 'en' else 'خطأ في إعدادات اللغة بالخادم.'
            return self._http_json({'status': False, 'message': message, 'errors': [], 'data': None}, status=500)

        # 2. التحقق من التوكن
        token = self._get_bearer_from_headers()
        user = request.env['res.users'].sudo().search([('bearer_token', '=', token)], limit=1)
        if not user or not user.partner_id:
            message = "Invalid token or user." if simple_lang == 'en' else "رمز الدخول غير صالح أو المستخدم غير موجود."
            return self._http_json({'status': False, 'message': message, 'errors': [], 'data': None}, status=401)

        # 3. قراءة المدخلات
        data = kwargs
        try:
            line_id = int(data.get('line_id'))
        except (ValueError, TypeError):
            message = "Line ID is required." if simple_lang == 'en' else "معرّف السطر مطلوب."
            return self._http_json({'status': False, 'message': message, 'errors': [], 'data': None}, status=400)

        # 4. البحث عن السلة والسطر (مع تأمين)
        SaleOrder = request.env['sale.order'].sudo()
        cart = SaleOrder.search([
            ('partner_id', '=', user.partner_id.id),
            ('state', '=', 'draft')
        ], limit=1)

        line = request.env['sale.order.line'].sudo().search([
            ('id', '=', line_id),
            ('order_id', '=', cart.id)  # (مهم) تأكد أن السطر ده في سلة المستخدم ده
        ], limit=1)

        if not line:
            message = "Item not found in your cart." if simple_lang == 'en' else "المنتج غير موجود في سلتك."
            return self._http_json({'status': False, 'message': message, 'errors': [], 'data': None}, status=404)

        # 5. تنفيذ الحذف
        try:
            line.sudo().unlink()

            # 6. جلب بيانات السلة المحدثة (باستخدام الدالة المساعدة)
            _msg, cart_data, _status = self._get_cart_data_for_user(user, odoo_lang_code)

            final_message = "Item removed from cart." if simple_lang == 'en' else "تم حذف المنتج من السلة."

            return self._http_json({
                'status': True,
                'message': final_message,
                'errors': [],
                'data': cart_data  # إرجاع السلة المحدثة بالكامل
            }, status=200)

        except Exception as e:
            _logger.error(f"Failed to delete item from cart: {e}", exc_info=True)
            message = "An error occurred while deleting item." if simple_lang == 'en' else "حدث خطأ أثناء حذف المنتج."
            return self._http_json({'status': False, 'message': message, 'errors': [], 'data': None}, status=500)

        # -----------------------------------------------------------------
        # API تغيير كلمة المرور (للمستخدم المسجل)
        # -----------------------------------------------------------------
        #
        #

    @http.route('/mobile/profile/change_password', type='http', auth='public', methods=['POST'], csrf=False)
    def change_password(self, **kwargs):

        # 1. إعداد اللغة
        # ---------------------------------------------------------------
        simple_lang = request.httprequest.headers.get('lang', 'en').lower()
        lang_map = {'en': 'en_US', 'ar': 'ar_EG'}
        odoo_lang_code = lang_map.get(simple_lang, 'en_US')
        try:
            request.env.context = dict(request.env.context, lang=odoo_lang_code)
        except Exception:
            pass

        # 2. التحقق من التوكن (Authentication)
        # ---------------------------------------------------------------
        token = self._get_bearer_from_headers()
        if not token:
            return self._http_json({
                'status': False,
                'message': "Authentication required." if simple_lang == 'en' else "يرجى تسجيل الدخول أولاً.",
                'errors': [],
                'data': None
            }, status=401)

        user = request.env['res.users'].sudo().search([('bearer_token', '=', token)], limit=1)
        if not user:
            return self._http_json({
                'status': False,
                'message': "Invalid token." if simple_lang == 'en' else "رمز الدخول غير صالح.",
                'errors': [],
                'data': None
            }, status=401)

        # 3. قراءة المدخلات والتحقق منها (Validation)
        # ---------------------------------------------------------------
        data = kwargs
        old_password = data.get('old_password')
        new_password = data.get('new_password')
        password_confirm = data.get('password_confirm')

        errors = []
        if not old_password:
            errors.append({'field': 'old_password', 'message': 'Required' if simple_lang == 'en' else 'مطلوب'})
        if not new_password:
            errors.append({'field': 'new_password', 'message': 'Required' if simple_lang == 'en' else 'مطلوب'})
        if not password_confirm:
            errors.append({'field': 'password_confirm', 'message': 'Required' if simple_lang == 'en' else 'مطلوب'})

        if errors:
            return self._http_json({
                'status': False,
                'message': "Validation failed." if simple_lang == 'en' else "بيانات ناقصة.",
                'errors': errors,
                'data': None
            }, status=400)

        if new_password != password_confirm:
            return self._http_json({
                'status': False,
                'message': "New passwords do not match." if simple_lang == 'en' else "كلمتا المرور الجديدتان غير متطابقتين.",
                'errors': [{'field': 'password_confirm', 'message': 'Mismatch'}],
                'data': None
            }, status=400)

        # 4. التحقق من كلمة المرور القديمة (Odoo 18 compatible)
        # ---------------------------------------------------------------
        try:
            credential = {
                'login': user.login,
                'password': old_password,
                'type': 'password'
            }

            # في Odoo 18، يجب تمرير user_agent_env
            uid = request.env['res.users'].sudo()._login(
                request.env.cr.dbname,
                credential,
                user_agent_env=request.httprequest.environ
            )

            if not uid:
                raise odoo.exceptions.AccessDenied()

        except odoo.exceptions.AccessDenied:
            return self._http_json({
                'status': False,
                'message': "Old password incorrect." if simple_lang == 'en' else "كلمة المرور القديمة غير صحيحة.",
                'errors': [{'field': 'old_password', 'message': 'Incorrect'}],
                'data': None
            }, status=401)
        except Exception as e:
            _logger.error(f"Credential check error: {e}", exc_info=True)
            return self._http_json({
                'status': False,
                'message': "Server error during verification.",
                'errors': [],
                'data': None
            }, status=500)

        # 5. تنفيذ التغيير (Action)
        # ---------------------------------------------------------------
        try:
            user.sudo().write({'password': new_password})

            return self._http_json({
                'status': True,
                'message': "Password updated successfully." if simple_lang == 'en' else "تم تحديث كلمة المرور بنجاح.",
                'errors': [],
                'data': None  # لا توجد بيانات إضافية للإرجاع
            }, status=200)

        except Exception as e:
            _logger.error(f"Failed to change password: {e}", exc_info=True)
            return self._http_json({
                'status': False,
                'message': "An error occurred while updating password." if simple_lang == 'en' else "حدث خطأ أثناء تحديث كلمة المرور.",
                'errors': [],
                'data': None
            }, status=500)

     # -----------------------------------------------------------------
     # API جلب قائمة مشتريات (طلبات) المستخدم
     # -----------------------------------------------------------------
    @http.route('/mobile/profile/orders', type='http', auth='public', methods=['POST'], csrf=False)
    def get_my_orders(self, **kwargs):

            # 1. إعداد اللغة
            simple_lang = request.httprequest.headers.get('lang', 'en').lower()
            lang_map = {'en': 'en_US', 'ar': 'ar_EG'}
            odoo_lang_code = lang_map.get(simple_lang, 'en_US')

            try:
                request.env.context = dict(request.env.context, lang=odoo_lang_code)
            except Exception as e:
                _logger.error(f"Invalid language code config: {e}")
                message = 'Server language configuration error.' if simple_lang == 'en' else 'خطأ في إعدادات اللغة بالخادم.'
                return self._http_json({
                    'status': False, 'message': message,
                    'errors': [{'field': 'general', 'message': str(e)}], 'data': None
                }, status=500)

            # 2. التحقق من التوكن (إجباري)
            token = self._get_bearer_from_headers()
            user = request.env['res.users'].sudo().search([('bearer_token', '=', token)], limit=1)
            if not user or not user.partner_id:
                message = "Invalid token or user." if simple_lang == 'en' else "رمز الدخول غير صالح أو المستخدم غير موجود."
                return self._http_json({
                    'status': False, 'message': message, 'errors': [], 'data': None
                }, status=401)

            # 3. قراءة بارامترات الـ Pagination
            data = kwargs
            try:
                page = int(data.get('page', 1))
                limit = int(data.get('limit', 20))
                offset = (page - 1) * limit

            except (ValueError, TypeError):
                message = "Invalid parameter type (page, limit)." if simple_lang == 'en' else "نوع البارامتر غير صالح (page, limit)."
                return self._http_json({
                    'status': False, 'message': message,
                    'errors': [], 'data': None
                }, status=400)

            # 4. بناء الـ Domain (شروط البحث)
            # نريد جلب كل الطلبات ما عدا السلات (draft)
            domain = [
                ('partner_id', '=', user.partner_id.id),
                ('state', 'in', ['sale', 'done', 'cancel'])  # 'sale' = قيد المعالجة, 'done' = مكتمل, 'cancel' = ملغي
            ]

            # 5. البحث عن الطلبات
            SaleOrder = request.env['sale.order'].sudo().with_context(lang=odoo_lang_code)

            total_orders = SaleOrder.search_count(domain)
            orders = SaleOrder.search(
                domain,
                order='date_order desc',  # الأحدث أولاً
                limit=limit,
                offset=offset
            )

            # 6. تجهيز بيانات الرد
            orders_data = []
            for order in orders:
                # جلب ترجمة "الحالة" (مثل "تم التسليم" بدلاً من "done")
                state_display = dict(order._fields['state'].selection).get(order.state)

                # جلب صورة أول منتج في الطلب (كصورة مصغرة)
                first_product_image = None
                if order.order_line:
                    first_product_image = f'/web/image/product.product/{order.order_line[0].product_id.id}/image_256'

                orders_data.append({
                    'id': order.id,
                    'name': order.name,  # رقم الطلب (SO001)
                    'date_order': order.date_order.strftime('%Y-%m-%d %H:%M:%S'),
                    'state_code': order.state,  # (للتطبيق: 'sale', 'done', 'cancel')
                    'state_display': state_display,  # (للعرض: 'طلب بيع', 'مكتمل', 'ملغي')
                    'amount_total': order.amount_total,
                    'currency': order.currency_id.name if order.currency_id else '',
                    'item_count': len(order.order_line),  # عدد أنواع المنتجات في الطلب
                    'thumbnail_url': first_product_image
                })

            # 7. تجهيز بيانات الـ Pagination
            pagination_data = {
                'total_items': total_orders,
                'per_page': limit,
                'current_page': page,
                'total_pages': math.ceil(total_orders / limit),
            }

            message = "Orders retrieved successfully." if simple_lang == 'en' else "تم جلب الطلبات بنجاح."

            return self._http_json({
                'status': True,
                'message': message,
                'errors': [],
                'data': {
                    'orders': orders_data,
                    'pagination': pagination_data
                }
            }, status=200)

     # -----------------------------------------------------------------
     # API جلب تفاصيل طلب واحد
     # -----------------------------------------------------------------

    @http.route('/mobile/profile/order/detail', type='http', auth='public', methods=['POST'], csrf=False)
    def get_order_detail(self, **kwargs):

        # 1. إعداد اللغة
        simple_lang = request.httprequest.headers.get('lang', 'en').lower()
        lang_map = {'en': 'en_US', 'ar': 'ar_EG'}
        odoo_lang_code = lang_map.get(simple_lang, 'en_US')

        try:
            request.env.context = dict(request.env.context, lang=odoo_lang_code)
        except Exception as e:
            _logger.error(f"Invalid language code config: {e}")
            message = 'Server language configuration error.' if simple_lang == 'en' else 'خطأ في إعدادات اللغة بالخادم.'
            return self._http_json({
                'status': False, 'message': message,
                'errors': [{'field': 'general', 'message': str(e)}], 'data': None
            }, status=500)

        # 2. التحقق من التوكن (إجباري)
        token = self._get_bearer_from_headers()
        user = request.env['res.users'].sudo().search([('bearer_token', '=', token)], limit=1)
        if not user or not user.partner_id:
            message = "Invalid token or user." if simple_lang == 'en' else "رمز الدخول غير صالح أو المستخدم غير موجود."
            return self._http_json({
                'status': False, 'message': message, 'errors': [], 'data': None
            }, status=401)

        # 3. قراءة 'order_id' من الـ Body
        data = kwargs
        try:
            order_id = int(data.get('order_id'))
        except (ValueError, TypeError):
            message = "Order ID is required." if simple_lang == 'en' else "معرّف الطلب (order_id) مطلوب."
            return self._http_json({
                'status': False, 'message': message,
                'errors': [{'field': 'order_id', 'message': message}], 'data': None
            }, status=400)  # 400 Bad Request

        # 4. البحث عن الطلب (مع التحقق من الملكية)
        SaleOrder = request.env['sale.order'].sudo().with_context(lang=odoo_lang_code)

        # (مهم جداً) نتأكد أن الطلب يخص هذا المستخدم
        order = SaleOrder.search([
            ('id', '=', order_id),
            ('partner_id', '=', user.partner_id.id)
        ], limit=1)

        if not order:
            message = "Order not found or access denied." if simple_lang == 'en' else "الطلب غير موجود أو لا تملك صلاحية الوصول إليه."
            return self._http_json({
                'status': False, 'message': message,
                'errors': [{'field': 'order_id', 'message': message}], 'data': None
            }, status=404)  # 404 Not Found

        # 5. تجهيز قائمة المنتجات المشتراة
        products_data = []
        for line in order.order_line:
            products_data.append({
                'product_id': line.product_id.id,
                'name': line.product_id.name,
                'qty': line.product_uom_qty,
                'price_unit': line.price_unit,
                'image_url': f'/web/image/product.product/{line.product_id.id}/image_512'
            })

        # 6. تجهيز عنوان الشحن
        shipping_address = order.partner_shipping_id
        address_data = {
            'name': shipping_address.name,
            'street': shipping_address.street or '',
            'city': shipping_address.city or '',
            'country': shipping_address.country_id.name if shipping_address.country_id else '',
            'phone': shipping_address.phone or '',
            'full_display': shipping_address.display_name
        }

        # 7. تجهيز بيانات الدفع (كما في الصورة)
        # (نفترض أننا سنجلب أول معاملة دفع مرتبطة بهذا الطلب)
        transaction = request.env['payment.transaction'].sudo().search([
            ('sale_order_ids', 'in', order.id)
        ], limit=1, order='create_date desc')

        payment_provider_name = "غير محدد"
        if transaction and transaction.provider_id:
            payment_provider_name = transaction.provider_id.display_name
        elif order.payment_acquirer_id:  # (طريقة احتياطية)
            payment_provider_name = order.payment_acquirer_id.display_name

        payment_data = {
            'provider_name': payment_provider_name,  # (مثل "فيزا")
            'amount_total': order.amount_total,
            'currency': order.currency_id.name if order.currency_id else ''
        }

        # 8. تجميع الرد النهائي
        state_display = dict(order._fields['state'].selection).get(order.state)

        data = {
            'id': order.id,
            'name': order.name,  # (SO001)
            'state_code': order.state,
            'state_display': state_display,  # ("تم التسليم")
            'date_order': order.date_order.strftime('%Y-%m-%d %H:%M:%S'),
            'products': products_data,
            'shipping_address': address_data,
            'payment_info': payment_data,
            'totals': {
                'amount_untaxed': order.amount_untaxed,
                'amount_tax': order.amount_tax,
                'amount_total': order.amount_total
            }
        }

        message = "Order details retrieved successfully." if simple_lang == 'en' else "تم جلب تفاصيل الطلب بنجاح."

        return self._http_json({
            'status': True,
            'message': message,
            'errors': [],
            'data': data
        }, status=200)


    # -----------------------------------------------------------------
    # API إضافة منتج للمفضلة (مُعدل لـ Community)
    # -----------------------------------------------------------------

    @http.route('/mobile/wishlist/add', type='http', auth='public', methods=['POST'], csrf=False)
    def add_to_wishlist(self, **kwargs):

        # 1. إعداد اللغة
        simple_lang = request.httprequest.headers.get('lang', 'en').lower()
        # ... (كود اللغة)

        # 2. التحقق من التوكن
        token = self._get_bearer_from_headers()
        user = request.env['res.users'].sudo().search([('bearer_token', '=', token)], limit=1)
        if not user or not user.partner_id:
            message = "Invalid token or user." if simple_lang == 'en' else "رمز الدخول غير صالح أو المستخدم غير موجود."
            return self._http_json({'status': False, 'message': message, 'errors': [], 'data': None}, status=401)

        # 3. قراءة ID المنتج (الرئيسي)
        data = kwargs
        try:
            product_id = int(data.get('product_id'))
        except (ValueError, TypeError):
            message = "Product ID is required." if simple_lang == 'en' else "معرّف المنتج مطلوب."
            return self._http_json({'status': False, 'message': message, 'errors': [], 'data': None}, status=400)

        # 4. التحقق من وجود المنتج وجلب المتغير
        product = request.env['product.template'].sudo().search([('id', '=', product_id)], limit=1)
        if not product:
            message = "Product not found." if simple_lang == 'en' else "المنتج غير موجود."
            return self._http_json({'status': False, 'message': message, 'errors': [], 'data': None}, status=404)

        # (مهم) نأخذ أول متغير متاح لهذا المنتج
        product_variant = product.product_variant_id or product.product_variant_ids[:1]
        if not product_variant:
            message = "Product has no valid variant to add." if simple_lang == 'en' else "لا يمكن إضافة هذا المنتج لعدم وجود متغيرات له."
            return self._http_json({'status': False, 'message': message, 'errors': [], 'data': None}, status=400)

        # 5. الإضافة الفعلية (باستخدام الموديل الجديد)
        Wishlist = request.env['mobile.wishlist'].sudo()  # 👈 (تم التعديل هنا)

        try:
            existing = Wishlist.search([
                ('product_id', '=', product_variant.id),
                ('partner_id', '=', user.partner_id.id)
            ], limit=1)

            if existing:
                message = "Product already in wishlist." if simple_lang == 'en' else "المنتج موجود بالفعل في المفضلة."
            else:
                Wishlist.create({
                    'product_id': product_variant.id,
                    'partner_id': user.partner_id.id,
                })
                message = "Product added to wishlist." if simple_lang == 'en' else "تمت إضافة المنتج للمفضلة."

            wishlist_count = Wishlist.search_count([('partner_id', '=', user.partner_id.id)])

            return self._http_json({
                'status': True,
                'message': message,
                'errors': [],
                'data': {'wishlist_count': wishlist_count}
            }, status=200)

        except Exception as e:
            _logger.error(f"Failed to add to wishlist: {e}", exc_info=True)
            message = "An error occurred." if simple_lang == 'en' else "حدث خطأ."
            return self._http_json({'status': False, 'message': message, 'errors': [], 'data': None}, status=500)

    # -----------------------------------------------------------------
    # API حذف منتج من المفضلة (مُعدل لـ Community)
    # -----------------------------------------------------------------
    @http.route('/mobile/wishlist/remove', type='http', auth='public', methods=['POST'], csrf=False)
    def remove_from_wishlist(self, **kwargs):

        # 1. اللغة
        simple_lang = request.httprequest.headers.get('lang', 'en').lower()
        # ... (كود اللغة)

        # 2. التحقق من التوكن
        token = self._get_bearer_from_headers()
        user = request.env['res.users'].sudo().search([('bearer_token', '=', token)], limit=1)
        if not user or not user.partner_id:
            message = "Invalid token or user." if simple_lang == 'en' else "رمز الدخول غير صالح أو المستخدم غير موجود."
            return self._http_json({'status': False, 'message': message, 'errors': [], 'data': None}, status=401)

        # 3. قراءة ID المنتج (الرئيسي)
        data = kwargs
        try:
            product_id = int(data.get('product_id'))
        except (ValueError, TypeError):
            message = "Product ID is required." if simple_lang == 'en' else "معرّف المنتج مطلوب."
            return self._http_json({'status': False, 'message': message, 'errors': [], 'data': None}, status=400)

        # 4. جلب كل متغيرات هذا المنتج
        product_variants = request.env['product.product'].sudo().search([
            ('product_tmpl_id', '=', product_id)
        ])
        if not product_variants:
            message = "Product not found." if simple_lang == 'en' else "المنتج غير موجود."
            return self._http_json({'status': False, 'message': message, 'errors': [], 'data': None}, status=404)

        # 5. الحذف الفعلي (باستخدام الموديل الجديد)
        Wishlist = request.env['mobile.wishlist'].sudo()  # 👈 (تم التعديل هنا)

        items_to_remove = Wishlist.search([
            ('product_id', 'in', product_variants.ids),
            ('partner_id', '=', user.partner_id.id)
        ])

        if items_to_remove:
            items_to_remove.unlink()
            message = "Product removed from wishlist." if simple_lang == 'en' else "تم حذف المنتج من المفضلة."
        else:
            message = "Product not found in wishlist." if simple_lang == 'en' else "المنتج غير موجود في المفضلة."

        wishlist_count = Wishlist.search_count([('partner_id', '=', user.partner_id.id)])

        return self._http_json({
            'status': True,
            'message': message,
            'errors': [],
            'data': {'wishlist_count': wishlist_count}
        }, status=200)

    # -----------------------------------------------------------------
    # API جلب قائمة المفضلة (مُعدل لـ Community)
    # -----------------------------------------------------------------
    @http.route('/mobile/wishlist/get', type='http', auth='public', methods=['POST'], csrf=False)
    def get_wishlist(self, **kwargs):

        # 1. اللغة
        simple_lang = request.httprequest.headers.get('lang', 'en').lower()
        lang_map = {'en': 'en_US', 'ar': 'ar_EG'}
        odoo_lang_code = lang_map.get(simple_lang, 'en_US')
        # ... (كود اللغة)

        # 2. التحقق من التوكن
        token = self._get_bearer_from_headers()
        user = request.env['res.users'].sudo().search([('bearer_token', '=', token)], limit=1)
        if not user or not user.partner_id:
            message = "Invalid token or user." if simple_lang == 'en' else "رمز الدخول غير صالح أو المستخدم غير موجود."
            return self._http_json({'status': False, 'message': message, 'errors': [], 'data': None}, status=401)

        # 3. قراءة الـ Pagination
        data = kwargs
        try:
            page = int(data.get('page', 1))
            limit = int(data.get('limit', 20))
            offset = (page - 1) * limit
        except (ValueError, TypeError):
            message = "Invalid parameter type (page, limit)." if simple_lang == 'en' else "نوع البارامتر غير صالح."
            return self._http_json({'status': False, 'message': message, 'errors': [], 'data': None}, status=400)

        # 4. البحث عن كل عناصر المفضلة (باستخدام الموديل الجديد)
        Wishlist = request.env['mobile.wishlist'].sudo()  # 👈 (تم التعديل هنا)
        domain = [('partner_id', '=', user.partner_id.id)]

        total_items = Wishlist.search_count(domain)
        wishlist_items = Wishlist.search(
            domain,
            order='create_date desc',
            limit=limit,
            offset=offset
        )

        # 5. تجهيز بيانات المنتجات للرد
        products_data = []
        # جلب المنتجات الرئيسية (Templates) لتقليل التكرار
        product_templates = wishlist_items.mapped('product_id.product_tmpl_id').with_context(lang=odoo_lang_code)

        for prod in product_templates:
            products_data.append({
                'id': prod.id,
                'name': prod.name,
                'list_price': prod.list_price,
                'price': prod.list_price,
                'image_url': f'/web/image/product.template/{prod.id}/image_512',
                'rating_avg': getattr(prod, 'rating_avg', 0),
                'rating_count': getattr(prod, 'rating_count', 0),
                'is_in_wishlist': True
            })

        # 6. تجهيز الـ Pagination
        pagination_data = {
            'total_items': total_items,
            'per_page': limit,
            'current_page': page,
            'total_pages': math.ceil(total_items / limit),
        }

        message = "Wishlist retrieved successfully." if simple_lang == 'en' else "تم جلب المفضلة بنجاح."

        return self._http_json({
            'status': True,
            'message': message,
            'errors': [],
            'data': {
                'products': products_data,
                'pagination': pagination_data
            }
        }, status=200)

    # -----------------------------------------------------------------
    # API جلب المنتجات (العروض الخاصة / الخصومات) فقط
    # -----------------------------------------------------------------
    @http.route('/mobile/products/offers', type='http', auth='public', methods=['POST'], csrf=False)
    def get_special_offers(self, **kwargs):

            # 1. إعداد اللغة
            simple_lang = request.httprequest.headers.get('lang', 'en').lower()
            lang_map = {'en': 'en_US', 'ar': 'ar_EG'}
            odoo_lang_code = lang_map.get(simple_lang, 'en_US')
            try:
                request.env.context = dict(request.env.context, lang=odoo_lang_code)
            except Exception:
                pass

            # 2. التحقق من التوكن (إجباري لجلب قائمة الأسعار الصحيحة)
            token = self._get_bearer_from_headers()
            user = request.env['res.users'].sudo().search([('bearer_token', '=', token)], limit=1)
            if not user or not user.partner_id:
                message = "Invalid token or user." if simple_lang == 'en' else "رمز الدخول غير صالح أو المستخدم غير موجود."
                return self._http_json({'status': False, 'message': message, 'errors': [], 'data': None}, status=401)

            # 3. قراءة الـ Pagination
            data = kwargs
            try:
                page = int(data.get('page', 1))
                limit = int(data.get('limit', 20))
                offset = (page - 1) * limit
            except (ValueError, TypeError):
                message = "Invalid parameter type (page, limit)." if simple_lang == 'en' else "نوع البارامتر غير صالح."
                return self._http_json({'status': False, 'message': message, 'errors': [], 'data': None}, status=400)

            # 4. جلب قائمة الأسعار الخاصة بالمستخدم
            # (ده بيضمن إننا بنجيب العروض المخصصة للمستخدم ده)
            pricelist = user.partner_id.property_product_pricelist
            if not pricelist:
                # لو معندوش، هات العامة (Public Pricelist)
                pricelist = request.env['product.pricelist'].sudo().search([
                    ('selectable', '=', True)
                ], limit=1)

            if not pricelist:
                message = "No valid pricelist found." if simple_lang == 'en' else "لم يتم العثور على قائمة أسعار صالحة."
                return self._http_json({'status': False, 'message': message, 'errors': [], 'data': None}, status=404)

            # 5. البحث عن "قواعد الخصم" (ده الجزء الذكي)
            # نبحث عن القواعد اللي نوعها "خصم نسبة مئوية" ومرتبطة بمنتجات
            offer_rules_domain = [
                ('pricelist_id', '=', pricelist.id),
                ('product_tmpl_id', '!=', False),
                ('compute_price', '=', 'percentage')  # (خصم نسبة مئوية)
            ]

            PricelistItem = request.env['product.pricelist.item'].sudo()

            total_items = PricelistItem.search_count(offer_rules_domain)
            offer_rules = PricelistItem.search(
                offer_rules_domain,
                limit=limit,
                offset=offset
            )

            # 6. تجهيز بيانات المنتجات
            products_data = []
            ProductTemplate = request.env['product.template'].sudo().with_context(lang=odoo_lang_code)

            for rule in offer_rules:
                # جلب المنتج المرتبط بالقاعدة
                prod = ProductTemplate.browse(rule.product_tmpl_id.id)

                # حساب الأسعار
                list_price = prod.list_price

                # (مهم) نحسب السعر الجديد يدوياً بناءً على القاعدة
                discount_percent = rule.percent_price
                discount_amount = (list_price * discount_percent) / 100
                new_price = list_price - discount_amount

                products_data.append({
                    'id': prod.id,
                    'name': prod.name,
                    'list_price': list_price,  # السعر الأصلي
                    'price': new_price,  # السعر بعد الخصم
                    'discount_percentage': int(discount_percent),  # نسبة الخصم
                    'discount_amount': round(discount_amount, 2),  # قيمة الخصم
                    'image_url': f'/web/image/product.template/{prod.id}/image_512',
                    'rating_avg': getattr(prod, 'rating_avg', 0),
                })

            # 7. تجهيز الـ Pagination
            pagination_data = {
                'total_items': total_items,
                'per_page': limit,
                'current_page': page,
                'total_pages': math.ceil(total_items / limit),
            }

            message = "Special offers retrieved successfully." if simple_lang == 'en' else "تم جلب العروض الخاصة بنجاح."

            return self._http_json({
                'status': True,
                'message': message,
                'errors': [],
                'data': {
                    'products': products_data,
                    'pagination': pagination_data
                }
            }, status=200)
    # -----------------------------------------------------------------
    # API 1: إنشاء مشروع (Collection) مع المساحات (Spaces)
    # -----------------------------------------------------------------

    @http.route('/mobile/collection/create', type='http', auth='public', methods=['POST'], csrf=False)
    def create_collection_with_spaces(self, **kwargs):

        # 1. اللغة والتوكن
        simple_lang = request.httprequest.headers.get('lang', 'en').lower()
        token = self._get_bearer_from_headers()
        user = request.env['res.users'].sudo().search([('bearer_token', '=', token)], limit=1)
        if not user:
            message = "Invalid token" if simple_lang == 'en' else "رمز الوصول غير صالح"
            return self._http_json({'status': False, 'message': message, 'errors': [], 'data': None}, status=401)

        # 2. قراءة المدخلات
        data = kwargs
        collection_name = data.get('collection_name')
        # (مهم) التطبيق هيبعت أسماء المساحات كقايمة مفصولة بفاصلة: "Living Room,Kitchen,Bedroom"
        space_names_str = data.get('space_names')

        if not collection_name or not space_names_str:
            message = "Collection name and at least one space name are required." if simple_lang == 'en' else "اسم المشروع واسم مساحة واحدة على الأقل مطلوبان."
            return self._http_json({'status': False, 'message': message, 'errors': [], 'data': None}, status=400)

        space_names_list = space_names_str.split(',')

        # 3. إنشاء الـ Collection والـ Spaces (في عملية واحدة)
        try:
            # 1. إنشاء الـ Collection
            new_collection = request.env['build.collection'].sudo().create({
                'name': collection_name,
                'user_id': user.id
            })

            # 2. إنشاء الـ Spaces وربطها بالـ Collection
            space_ids_list = []
            BuildSpace = request.env['build.space'].sudo()
            for space_name in space_names_list:
                if space_name:  # (لتجنب الفواصل الزايدة)
                    new_space = BuildSpace.create({
                        'name': space_name,
                        'collection_id': new_collection.id
                    })
                    space_ids_list.append(new_space.id)

            message = "Project created successfully." if simple_lang == 'en' else "تم إنشاء المشروع بنجاح."
            return self._http_json({
                'status': True,
                'message': message,
                'errors': [],
                'data': {
                    'collection_id': new_collection.id,
                    'collection_name': new_collection.name,
                    'space_ids': space_ids_list
                }
            }, status=201)

        except Exception as e:
            _logger.error(f"Failed to create collection: {e}", exc_info=True)
            message = "An error occurred." if simple_lang == 'en' else "حدث خطأ."
            return self._http_json({'status': False, 'message': message, 'errors': [], 'data': None}, status=500)

   # -----------------------------------------------------------------
   # API 2: جلب كل المشاريع (Collections) للمستخدم
   # -----------------------------------------------------------------
    @http.route('/mobile/collection/list', type='http', auth='public', methods=['POST'], csrf=False)
    def get_user_collections(self, **kwargs):

            # 1. اللغة والتوكن
            simple_lang = request.httprequest.headers.get('lang', 'en').lower()
            token = self._get_bearer_from_headers()
            user = request.env['res.users'].sudo().search([('bearer_token', '=', token)], limit=1)
            if not user:
                return self._http_json({'status': False, 'message': "Invalid token", 'errors': [], 'data': None},
                                       status=401)

            # (Pagination)
            data = kwargs
            page = int(data.get('page', 1))
            limit = int(data.get('limit', 20))
            offset = (page - 1) * limit

            # 2. البحث عن كل الـ Collections الخاصة بالمستخدم
            domain = [('user_id', '=', user.id)]
            Collection = request.env['build.collection'].sudo()

            total_items = Collection.search_count(domain)
            collections = Collection.search(
                domain,
                order='create_date desc',
                limit=limit,
                offset=offset
            )

            # 3. تجهيز الرد
            collections_data = []
            for coll in collections:
                collections_data.append({
                    'id': coll.id,
                    'name': coll.name,
                    'space_count': coll.space_count  # (ده الحقل المحسوب اللي عملناه)
                })

            pagination_data = {
                'total_items': total_items,
                'per_page': limit,
                'current_page': page,
                'total_pages': math.ceil(total_items / limit),
            }

            message = "Collections retrieved." if simple_lang == 'en' else "تم جلب المشاريع."
            return self._http_json({
                'status': True,
                'message': message,
                'errors': [],
                'data': {
                    'collections': collections_data,
                    'pagination': pagination_data
                }
            }, status=200)


    # ----------------------------------------------------------------
    # API 3: إضافة منتج (بكمية) إلى مساحة (Space)
    # -----------------------------------------------------------------

    @http.route('/mobile/space/add_product', type='http', auth='public', methods=['POST'], csrf=False)
    def add_product_to_space(self, **kwargs):

        # 1. اللغة والتوكن
        simple_lang = request.httprequest.headers.get('lang', 'en').lower()
        token = self._get_bearer_from_headers()
        user = request.env['res.users'].sudo().search([('bearer_token', '=', token)], limit=1)
        if not user:
            return self._http_json({'status': False, 'message': "Invalid token", 'errors': [], 'data': None},
                                   status=401)

        # 2. قراءة المدخلات
        data = kwargs
        try:
            space_id = int(data.get('space_id'))
            product_id = int(data.get('product_id'))  # (ده ID المتغير product.product)
            quantity = float(data.get('quantity', 1.0))
        except (ValueError, TypeError):
            message = "Space ID, Product ID and Quantity are required." if simple_lang == 'en' else "معرّف المساحة والمنتج والكمية مطلوبان."
            return self._http_json({'status': False, 'message': message, 'errors': [], 'data': None}, status=400)

        # 3. التأكد أن المستخدم يملك هذا الـ Space
        space = request.env['build.space'].sudo().search([
            ('id', '=', space_id),
            ('collection_id.user_id', '=', user.id)  # (أمان: بنبحث عن طريق الأب)
        ], limit=1)

        if not space:
            message = "Space not found or access denied." if simple_lang == 'en' else "المساحة غير موجودة أو لا تملكها."
            return self._http_json({'status': False, 'message': message, 'errors': [], 'data': None}, status=404)

        # 4. إضافة المنتج (أو تحديث الكمية)
        try:
            SpaceLine = request.env['build.space.line'].sudo()

            # هل المنتج موجود أصلاً في الـ Space ده؟
            existing_line = SpaceLine.search([
                ('space_id', '=', space_id),
                ('product_id', '=', product_id)
            ], limit=1)

            if existing_line:
                # لو موجود، زود الكمية
                new_qty = existing_line.quantity + quantity
                existing_line.write({'quantity': new_qty})
                message = "Product quantity updated in space." if simple_lang == 'en' else "تم تحديث كمية المنتج."
            else:
                # لو مش موجود، اعمل سطر جديد
                SpaceLine.create({
                    'space_id': space_id,
                    'product_id': product_id,
                    'quantity': quantity
                })
                message = "Product added to space." if simple_lang == 'en' else "تمت إضافة المنتج للمساحة."

            return self._http_json({
                'status': True,
                'message': message,
                'errors': [],
                'data': None
            }, status=200)

        except Exception as e:
            _logger.error(f"Failed to add product to space: {e}", exc_info=True)
            message = "An error occurred." if simple_lang == 'en' else "حدث خطأ."
            return self._http_json({'status': False, 'message': message, 'errors': [], 'data': None}, status=500)

     # -----------------------------------------------------------------
     # API 4: جلب تفاصيل مشروع (Collection) بكل ما فيه
     # -----------------------------------------------------------------
        #
    @http.route('/mobile/collection/get_details', type='http', auth='public', methods=['POST'], csrf=False)
    def get_collection_details(self, **kwargs):

            # 1. اللغة والتوكن
            simple_lang = request.httprequest.headers.get('lang', 'en').lower()
            lang_map = {'en': 'en_US', 'ar': 'ar_EG'}
            odoo_lang_code = lang_map.get(simple_lang, 'en_US')
            try:
                request.env.context = dict(request.env.context, lang=odoo_lang_code)
            except Exception:
                pass

            token = self._get_bearer_from_headers()
            user = request.env['res.users'].sudo().search([('bearer_token', '=', token)], limit=1)
            if not user:
                return self._http_json({'status': False, 'message': "Invalid token", 'errors': [], 'data': None},
                                       status=401)

            # 2. قراءة ID المشروع
            data = kwargs
            try:
                collection_id = int(data.get('collection_id'))
            except (ValueError, TypeError):
                message = "Collection ID is required." if simple_lang == 'en' else "معرّف المشروع مطلوب."
                return self._http_json({'status': False, 'message': message, 'errors': [], 'data': None}, status=400)

            # 3. البحث عن المشروع
            collection = request.env['build.collection'].sudo().with_context(lang=odoo_lang_code).search([
                ('id', '=', collection_id),
                ('user_id', '=', user.id)
            ], limit=1)

            if not collection:
                message = "Collection not found or access denied." if simple_lang == 'en' else "المشروع غير موجود أو لا تملكه."
                return self._http_json({'status': False, 'message': message, 'errors': [], 'data': None}, status=404)

            # 4. تجميع بيانات الـ Spaces والمنتجات
            spaces_data = []
            for space in collection.space_ids:
                products_data = []
                for line in space.line_ids:
                    products_data.append({
                        'line_id': line.id,
                        'product_id': line.product_id.id,
                        'product_name': line.product_id.name,
                        'quantity': line.quantity,
                        'price_unit': line.price_unit,
                        'price_subtotal': line.price_subtotal,
                        'image_url': f'/web/image/product.product/{line.product_id.id}/image_256'
                    })

                spaces_data.append({
                    'space_id': space.id,
                    'space_name': space.name,
                    'total_price': space.total_price,
                    'products': products_data
                })

            message = "Collection details retrieved." if simple_lang == 'en' else "تم جلب تفاصيل المشروع."
            return self._http_json({
                'status': True,
                'message': message,
                'errors': [],
                'data': {
                    'collection_id': collection.id,
                    'collection_name': collection.name,
                    'spaces': spaces_data
                }
            }, status=200)

    # -----------------------------------------------------------------
    # API 5: جلب قائمة المشاريع والمساحات (عشان شاشة الإضافة)
    # -----------------------------------------------------------------

    @http.route('/mobile/collection/list_with_spaces', type='http', auth='public', methods=['POST'], csrf=False)
    def get_collections_with_spaces(self, **kwargs):

        # 1. اللغة والتوكن
        simple_lang = request.httprequest.headers.get('lang', 'en').lower()
        lang_map = {'en': 'en_US', 'ar': 'ar_EG'}
        odoo_lang_code = lang_map.get(simple_lang, 'en_US')
        try:
            request.env.context = dict(request.env.context, lang=odoo_lang_code)
        except Exception:
            pass

        token = self._get_bearer_from_headers()
        user = request.env['res.users'].sudo().search([('bearer_token', '=', token)], limit=1)
        if not user:
            return self._http_json({'status': False, 'message': "Invalid token", 'errors': [], 'data': None},
                                   status=401)

        # 2. البحث عن كل الـ Collections الخاصة بالمستخدم
        Collection = request.env['build.collection'].sudo().with_context(lang=odoo_lang_code)
        collections = Collection.search([('user_id', '=', user.id)])

        # 3. تجهيز الرد (شجرة من مستويين)
        data_tree = []
        for coll in collections:
            spaces = []
            for space in coll.space_ids:
                spaces.append({
                    'id': space.id,
                    'name': space.name
                })

            data_tree.append({
                'id': coll.id,
                'name': coll.name,
                'spaces': spaces
            })

        message = "Collections and spaces retrieved." if simple_lang == 'en' else "تم جلب المشاريع والمساحات."
        return self._http_json({
            'status': True,
            'message': message,
            'errors': [],
            'data': data_tree
        }, status=200)

    # -----------------------------------------------------------------
    # API 6: إضافة مساحة (Space) جديدة إلى مشروع (Collection) موجود
    # -----------------------------------------------------------------
    @http.route('/mobile/collection/add_space', type='http', auth='public', methods=['POST'], csrf=False)
    def add_space_to_collection(self, **kwargs):

            # 1. اللغة والتوكن
            simple_lang = request.httprequest.headers.get('lang', 'en').lower()
            token = self._get_bearer_from_headers()
            user = request.env['res.users'].sudo().search([('bearer_token', '=', token)], limit=1)
            if not user:
                message = "Invalid token" if simple_lang == 'en' else "رمز الوصول غير صالح"
                return self._http_json({'status': False, 'message': message, 'errors': [], 'data': None}, status=401)

            # 2. قراءة المدخلات
            data = kwargs
            try:
                collection_id = int(data.get('collection_id'))
                space_name = data.get('space_name')
            except (ValueError, TypeError):
                message = "Collection ID is required." if simple_lang == 'en' else "معرّف المشروع مطلوب."
                return self._http_json({'status': False, 'message': message, 'errors': [], 'data': None}, status=400)

            if not space_name:
                message = "Space name is required." if simple_lang == 'en' else "اسم المساحة مطلوب."
                return self._http_json({'status': False, 'message': message, 'errors': [], 'data': None}, status=400)

            # 3. التأكد أن المستخدم يملك هذا الـ Collection
            collection = request.env['build.collection'].sudo().search([
                ('id', '=', collection_id),
                ('user_id', '=', user.id)  # (أمان)
            ], limit=1)

            if not collection:
                message = "Collection not found or access denied." if simple_lang == 'en' else "المشروع غير موجود أو لا تملكه."
                return self._http_json({'status': False, 'message': message, 'errors': [], 'data': None}, status=404)

            # 4. إنشاء الـ Space
            try:
                new_space = request.env['build.space'].sudo().create({
                    'name': space_name,
                    'collection_id': collection.id
                })

                message = "Space added successfully." if simple_lang == 'en' else "تمت إضافة المساحة بنجاح."
                return self._http_json({
                    'status': True,
                    'message': message,
                    'errors': [],
                    'data': {
                        'space_id': new_space.id,
                        'space_name': new_space.name
                    }
                }, status=201)  # 201 Created

            except Exception as e:
                _logger.error(f"Failed to add space: {e}", exc_info=True)
                message = "An error occurred." if simple_lang == 'en' else "حدث خطأ."
                return self._http_json({'status': False, 'message': message, 'errors': [], 'data': None}, status=500)

