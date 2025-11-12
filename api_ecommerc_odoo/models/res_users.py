from odoo import models, fields

class ResUsers(models.Model):
    _inherit = 'res.users'

    phone = fields.Char("Phone")
    country_code = fields.Char("country_code")
    bearer_token = fields.Char("Bearer Token")
    token_expiry = fields.Datetime("Token Expiry")
    otp_code = fields.Char("OTP Code")
    otp_expiry = fields.Datetime("OTP Expiry")
    location_ids = fields.One2many('res.user.location', 'user_id', string="User Locations")

