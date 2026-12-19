"""Simulated payments only; no external provider or real money."""
import asyncio

class Payment:
    async def authorize(self, amount):
        raise NotImplementedError

class DemoPayment(Payment):
    async def authorize(self, amount):
        await asyncio.sleep(0)
        if amount <= 0:
            raise ValueError("Positive amount required")
        return "approved"

async def process_payment(provider, amount):
    return await provider.authorize(amount)
