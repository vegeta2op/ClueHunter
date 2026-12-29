"""The scams people in India meet most, each with the fixed words used to look for news about it.

The AI may only pick from this list, and the search uses our words, so nothing from a person's message leaves for a news site.
"""

from __future__ import annotations

from typing import NamedTuple


class Trick(NamedTuple):
    name: str  # shown to people
    hint: str  # tells the AI when it fits
    search: str


TRICKS: dict[str, Trick] = {
    "fake_boss": Trick(
        "Fake boss or teacher",
        "claims to be the reader's boss, director, colleague, professor or college, is too busy to talk, and wants a quick task, gift cards or money",
        "\"boss scam\" WhatsApp",
    ),
    "new_number": Trick(
        "Family member with a new number",
        "claims to be a child, relative or friend with a new or borrowed number who needs money",
        "WhatsApp fraud posing as son OR daughter OR relative new number money",
    ),
    "digital_arrest": Trick(
        "Digital arrest",
        "police, CBI, customs, tax office or court threatens arrest or a case, often keeping the reader on a call",
        "digital arrest scam",
    ),
    "bank_kyc": Trick("Fake bank or KYC update", "bank account, card, KYC or PAN will be blocked unless the reader acts", "bank KYC update fraud"),
    "electricity_cut": Trick("Electricity cut-off", "power will be cut over an unpaid bill", "electricity bill disconnection message scam"),
    "sim_block": Trick("SIM or mobile block", "SIM, number or Aadhaar link will be stopped", "TRAI SIM block fake call scam"),
    "parcel": Trick("Parcel or courier fee", "a parcel is held and needs a fee, an address or a call", "fake courier parcel message scam"),
    "traffic_fine": Trick("Fake traffic fine", "a challan or fine to pay through a link or an app file", "fake e-challan APK scam"),
    "job_offer": Trick("Fake job or easy tasks", "easy income, paid reviews or likes, or a fee to get a job", "part-time job task scam"),
    "investment": Trick("Fake investment group", "stock tips, trading group, crypto or sure returns", "WhatsApp trading group fraud"),
    "loan": Trick("Fake loan", "instant or pre-approved loan from an unknown sender, or loan app threats", "instant loan app scam"),
    "prize": Trick("Prize, refund or cashback", "lottery, prize, wallet balance, refund or cashback to claim", "lottery message scam India"),
    "code_request": Trick("Asking for your code", "wants an OTP or code that reached the reader, or their WhatsApp", "WhatsApp verification code scam account hacked"),
    "buyer_qr": Trick("Buyer who sends a QR code", "a buyer, tenant or army officer who makes the reader scan a code or enter a PIN", "OLX QR code scam"),
    "foreign_friend": Trick("Gift from a friend abroad", "an online friend sends a costly gift that needs a fee", "foreign friend gift customs fraud"),
    "blackmail": Trick("Blackmail over a video", "threatens to share a private video or photo", "sextortion video call scam"),
    "fake_support": Trick("Fake customer care", "customer care or tech support wants an app installed or the screen shared", "fake customer care number fraud"),
    "government_scheme": Trick("Fake government scheme", "a government scheme or subsidy that needs a link, app or fee", "fake government scheme fraud link"),
    "invitation_file": Trick("Invitation with an app file", "a wedding card, photo or document that is really an app file", "wedding invitation APK scam"),
}
