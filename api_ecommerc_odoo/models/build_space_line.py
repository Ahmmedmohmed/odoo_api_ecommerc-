# -*- coding: utf-8 -*-
from odoo import models, fields, api


class BuildSpaceLine(models.Model):
    """
    ده السطر اللي جوه الـ Space، بيخزن المنتج والكمية
    """
    _name = 'build.space.line'
    _description = 'Build Project Space Line'

    space_id = fields.Many2one(
        'build.space',
        string="Space",
        required=True,
        ondelete='cascade'
    )

    product_id = fields.Many2one(
        'product.product',
        string='Product',
        required=True
    )

    quantity = fields.Float(string="Quantity", required=True, default=1.0)

    price_unit = fields.Float(
        string="Unit Price",
        compute='_compute_price_unit',
        store=True
    )

    price_subtotal = fields.Float(
        string="Subtotal",
        compute='_compute_price_subtotal',
        store=True
    )

    # بيجيب السعر من المنتج
    @api.depends('product_id')
    def _compute_price_unit(self):
        for line in self:
            line.price_unit = line.product_id.lst_price

    # بيحسب الإجمالي (الكمية * السعر)
    @api.depends('product_id', 'quantity', 'price_unit')
    def _compute_price_subtotal(self):
        for line in self:
            line.price_subtotal = line.quantity * line.price_unit