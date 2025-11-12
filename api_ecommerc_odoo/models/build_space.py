# -*- coding: utf-8 -*-
from odoo import models, fields, api


class BuildSpace(models.Model):
    _name = 'build.space'
    _description = 'Build Project Space'

    name = fields.Char(string="Space Name", required=True)

    collection_id = fields.Many2one(
        'build.collection',
        string="Collection",
        required=True,
        ondelete='cascade'
    )

    # --- (!! التعديل هنا !!) ---
    # شيلنا الـ Many2many
    # وضفنا One2many للجدول الجديد
    line_ids = fields.One2many(
        'build.space.line',  # 👈 اسم الموديل الجديد
        'space_id',
        string='Products Lines'
    )

    # --- (!! التعديل هنا !!) ---
    # بنحسب السعر الإجمالي من السطور
    total_price = fields.Float(
        string="Total Price",
        compute='_compute_total_price',
        store=True  # (الأفضل نخزنه)
    )

    @api.depends('line_ids.price_subtotal')
    def _compute_total_price(self):
        for space in self:
            space.total_price = sum(space.line_ids.mapped('price_subtotal'))