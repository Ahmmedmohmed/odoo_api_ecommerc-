from odoo import models, fields, api

class ResUserLocation(models.Model):
    _name = 'res.user.location'
    _description = 'User Location'

    user_id = fields.Many2one('res.users', string='User', required=True)
    name = fields.Char(string='Location Name', required=True)
    latitude = fields.Float(string='Latitude')
    longitude = fields.Float(string='Longitude')

    # الحقول الجديدة
    area = fields.Char(string='Area')
    street_name = fields.Char(string='Street Name')
    building_number = fields.Char(string='Building Number')
    apartment_number = fields.Char(string='Apartment Number')
