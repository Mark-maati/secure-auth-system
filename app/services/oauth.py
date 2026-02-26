import logging

import httpx

logger = logging.getLogger(__name__)

GOOGLE_TOKEN_URL = "https://oauth2.googleapis.com/token"
GOOGLE_USERINFO_URL = "https://www.googleapis.com/oauth2/v2/userinfo"
GITHUB_TOKEN_URL = "https://github.com/login/oauth/access_token"
GITHUB_USER_URL = "https://api.github.com/user"
GITHUB_EMAILS_URL = "https://api.github.com/user/emails"


async def exchange_google_code(code: str, client_id: str, client_secret: str, redirect_uri: str) -> dict | None:
    async with httpx.AsyncClient() as client:
        response = await client.post(
            GOOGLE_TOKEN_URL,
            data={
                "code": code,
                "client_id": client_id,
                "client_secret": client_secret,
                "redirect_uri": redirect_uri,
                "grant_type": "authorization_code",
            },
        )
        if response.status_code != 200:
            logger.error("Google token exchange failed: %s", response.text)
            return None

        tokens = response.json()
        userinfo_response = await client.get(
            GOOGLE_USERINFO_URL,
            headers={"Authorization": f"Bearer {tokens['access_token']}"},
        )
        if userinfo_response.status_code != 200:
            return None

        userinfo = userinfo_response.json()
        return {
            "provider": "google",
            "provider_user_id": userinfo["id"],
            "email": userinfo.get("email"),
            "access_token": tokens["access_token"],
            "refresh_token": tokens.get("refresh_token"),
        }


async def exchange_github_code(code: str, client_id: str, client_secret: str) -> dict | None:
    async with httpx.AsyncClient() as client:
        response = await client.post(
            GITHUB_TOKEN_URL,
            data={
                "code": code,
                "client_id": client_id,
                "client_secret": client_secret,
            },
            headers={"Accept": "application/json"},
        )
        if response.status_code != 200:
            logger.error("GitHub token exchange failed: %s", response.text)
            return None

        tokens = response.json()
        access_token = tokens.get("access_token")
        if not access_token:
            return None

        user_response = await client.get(
            GITHUB_USER_URL,
            headers={"Authorization": f"Bearer {access_token}"},
        )
        if user_response.status_code != 200:
            return None

        user_data = user_response.json()

        # Get primary email
        email = user_data.get("email")
        if not email:
            emails_response = await client.get(
                GITHUB_EMAILS_URL,
                headers={"Authorization": f"Bearer {access_token}"},
            )
            if emails_response.status_code == 200:
                for e in emails_response.json():
                    if e.get("primary"):
                        email = e["email"]
                        break

        return {
            "provider": "github",
            "provider_user_id": str(user_data["id"]),
            "email": email,
            "access_token": access_token,
        }
