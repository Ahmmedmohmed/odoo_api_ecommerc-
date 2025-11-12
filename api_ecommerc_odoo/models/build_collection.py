# -*- coding: utf-8 -*-
from odoo import models, fields, api


class BuildCollection(models.Model):
    _name = 'build.collection'
    _description = 'Build Project (Collection)'

    name = fields.Char(string="Collection Name", required=True)
    user_id = fields.Many2one('res.users', string="User", required=True, ondelete='cascade')

    space_ids = fields.One2many(
        'build.space',
        'collection_id',
        string="Spaces"
    )

    space_count = fields.Integer(
        string="Space Count",
        compute='_compute_space_count'
    )

    @api.depends('space_ids')
    def _compute_space_count(self):
        for collection in self:
            collection.space_count = len(collection.space_ids)