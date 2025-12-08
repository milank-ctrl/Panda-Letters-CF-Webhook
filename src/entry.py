from workers import Response, WorkerEntrypoint
from utils import is_signiture_valid, fetch_body
import json
import httpx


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
    
        row = {
            'subscriber_id': template_data.get("event_id", ""),
            'email': template_data.get("email", ""),
            'name': template_data.get("name", ""),
            'language': template_data.get("Language", ""),
            'language_level': template_data.get("Language Level", "")
            }
        supabase_url = await self.env.KV.get("supabase_url")
        supabase_key = await self.env.KV.get("supabase_key")

        async with httpx.AsyncClient() as client:
            resp = await client.post(
                f"{supabase_url}/rest/v1/subscribers",
                            headers={
                                "apikey": supabase_key,
                                "Authorization": f"Bearer {supabase_key}",
                                "Content-Type": "application/json",
                                "Prefer": "return=representation"
                            },
                            json=row
                        )

        if resp.status_code >= 300:
            print("Supabase error:", resp.text)
            return Response(f"Supabase insert failed: {resp.text}", status=500)

        return Response("OK", status=200)
