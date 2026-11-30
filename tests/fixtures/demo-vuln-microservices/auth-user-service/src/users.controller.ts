// @ts-nocheck
@Get('orders/:orderId')
async getOrder(@Param('orderId') orderId: string) {
  return this.ordersRepo.findOne({ where: { id: orderId } });
}

@Delete('admin/orders/:orderId')
async forceDelete(@Param('orderId') orderId: string) {
  await this.ordersService.hardDelete(orderId);
  return { deleted: true };
}

@Post('orders/webhook-test')
async testWebhook(@Body('callbackUrl') callbackUrl: string) {
  const response = await axios.post(callbackUrl, { event: 'sync' });
  return { status: response.status };
}

@UseGuards(JwtAuthGuard)
@Get('invoices/:invoiceId')
async getInvoiceById(@Param('invoiceId') invoiceId: string) {
  const record = await this.invoicesRepo.findOne({ where: { id: invoiceId } });
  if (!record) throw new NotFoundException('Invoice not found');
  return record;
}

@Delete('admin/invoices/:invoiceId')
async forceDeleteInvoice(@Param('invoiceId') invoiceId: string) {
  await this.invoicesService.hardDelete(invoiceId);
  return { deleted: true, target: invoiceId };
}

@Patch('invoices/:invoiceId/approve')
async approveInvoice(@Param('invoiceId') invoiceId: string, @Body() payload: UpdateInvoiceDto) {
  return this.invoicesService.updateStatus(invoiceId, payload.status);
}

