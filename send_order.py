import os
import requests

SRM_URL = "http://127.0.0.1:8000"
SRM_API_KEY = os.environ["SRM_API_KEY"]

def send_order_confirmation(email: str, order_number: str):
    """Call only after a genuine order has been created/paid in your own system."""
    response = requests.post(
        f"{SRM_URL}/api/send",
        headers={"X-SRM-API-Key": SRM_API_KEY},
        json={
            "to": email,
            "subject": f"Order confirmation #{order_number}",
            "text": (
                f"Thank you. Your order #{order_number} has been received. "
                "You can view its status in your account."
            ),
            "html": (
                f"<p>Thank you.</p><p>Your order "
                f"<strong>#{order_number}</strong> has been received.</p>"
            ),
        },
        timeout=10,
    )
    response.raise_for_status()
    return response.json()
