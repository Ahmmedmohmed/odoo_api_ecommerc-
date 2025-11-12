from odoo import models, fields, api
import random

class MobileOTP(models.Model):
    _name = 'mobile.otp'
    _description = 'Temporary OTP storage'

    name = fields.Char()
    email = fields.Char()
    phone = fields.Char()
    otp = fields.Char()
    expiry = fields.Datetime()
    country_code = fields.Char()
    password = fields.Char()