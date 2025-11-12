# -*- coding: utf-8 -*-
from odoo import models, fields


class MobileWishlist(models.Model):
    """
    موديل مخصص لتخزين "المفضلة" (Wishlist) الخاصة بتطبيق الموبايل
    """
    _name = 'mobile.wishlist'
    _description = 'Mobile App Wishlist'

    # (مهم) نربط بالمتغير (product.product) وليس الرئيسي
    product_id = fields.Many2one(
        'product.product',
        string='Product Variant',
        required=True,
        ondelete='cascade'  # إذا تم حذف المنتج، احذفه من المفضلة
    )

    partner_id = fields.Many2one(
        'res.partner',
        string='Partner',
        required=True,
        ondelete='cascade'  # إذا تم حذف العميل، احذف مفضلته
    )

    _sql_constraints = [
        (
            'partner_product_uniq',
            'unique(partner_id, product_id)',
            'لا يمكنك إضافة نفس المنتج إلى المفضلة أكثر من مرة.'
        )
    ]