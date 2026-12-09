"""Application business logic independent of cryptography."""

import base64
import hashlib


def process_order(order):

    return {
        "status": "ORDER_CONFIRMED",
        "order_id": order["order_id"],
        "product": order["product"],
        "amount": order["amount"],
        "currency": "INR",
    }


def process_message(message):

    return {
        "status": "MESSAGE_RECEIVED",
        "message_id": message["message_id"],
        "characters": len(message["text"]),
    }


def process_file(payload):

    content = base64.b64decode(
        payload["content"],
        validate=True,
    )

    return {
        "status": "FILE_RECEIVED",
        "filename": payload["filename"],
        "size": len(content),
        "sha256": hashlib.sha256(
            content
        ).hexdigest(),
    }


HANDLERS = {
    "E-commerce": process_order,
    "Messaging": process_message,
    "File transfer": process_file,
}


def sample_payload(application):

    if application == "E-commerce":

        return {
            "order_id": "ORD-101",
            "product": "Laptop",
            "amount": 45000,
        }

    if application == "Messaging":

        return {
            "message_id": "MSG-101",
            "text": "Synthetic confidential message",
        }

    if application == "File transfer":

        content = b"Synthetic confidential document"

        return {
            "filename": "sample.txt",
            "content": base64.b64encode(
                content
            ).decode("ascii"),
        }

    raise ValueError(
        f"Unknown application: {application}"
    )