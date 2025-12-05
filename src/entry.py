from workers import Response, WorkerEntrypoint
from utils import is_signiture_valid, fetch_body
import json


class Default(WorkerEntrypoint):
    async def fetch(self, request):
        signing_secret = await self.env.KV.get("tally_signing_secret")

        if not signing_secret:
            return Response("Signing secret not found", status=500)

        if isinstance(signing_secret, str):
            signing_secret_bytes = signing_secret.encode()
        else:
            signing_secret_bytes = signing_secret 
    
        received_signature = request.headers.get("tally-signature", "")
        raw_payload = await request.text()
        payload_bytes = raw_payload.encode()

        signiture_valid = is_signiture_valid(signing_secret_bytes, payload_bytes, received_signature)

        if not signiture_valid:
            return Response("Invalid signiture", status=401)
        
        payload_body = json.loads(raw_payload)

        template_data = fetch_body(payload_body)
        print(template_data)

        stmt = self.env.DB.prepare("""
            INSERT INTO subscribers (
                event_id, created_at, form_id, email, name, language, language_level
            )
            VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7)""")

        await stmt.bind(
            template_data.get("event_id", ""),
            template_data.get("created_at", ""),
            template_data.get("form_id", ""),
            template_data.get("email", ""),
            template_data.get("name", ""),
            template_data.get("Language", ""),
            template_data.get("Language Level", "")
        ).run()

        return Response("OK", status=200)
