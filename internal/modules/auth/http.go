package auth

import (
	"context"
	"net/http"

	"github.com/gin-gonic/gin"

	"tthoron/backend/internal/platform/httpx"
	"tthoron/backend/internal/platform/social"
)

func (s *Service) Register(pub, authed *gin.RouterGroup) {
	pub.GET("/auth/otp/channels", func(c *gin.Context) {
		c.JSON(http.StatusOK, gin.H{"channels": s.EnabledChannels()})
	})
	pub.POST("/auth/otp/send", s.sendCode(PurposeSignIn))
	pub.POST("/auth/otp/verify", tokens(s.VerifyOTP))

	pub.POST("/auth/signup/code", s.sendCode(PurposeSignUp))
	pub.POST("/auth/signup", tokens(s.SignUp))
	pub.POST("/auth/login", tokens(s.Login))
	// The code goes out whether or not the account exists, so the answer doesn't tell.
	pub.POST("/auth/password/forgot", s.sendCode(PurposeReset))
	pub.POST("/auth/password/reset", tokens(s.ResetPassword))
	authed.POST("/auth/password/change", func(c *gin.Context) {
		var req struct {
			CurrentPassword string `json:"current_password"`
			Password        string `json:"password"`
		}
		if !httpx.Bind(c, &req) {
			return
		}
		if err := s.ChangePassword(c.Request.Context(), httpx.P(c), req.CurrentPassword, req.Password); err != nil {
			httpx.Fail(c, err)
			return
		}
		c.Status(http.StatusNoContent)
	})

	pub.GET("/auth/social", func(c *gin.Context) {
		out := gin.H{"google": nil, "facebook": nil}
		if ids := s.cfg.Social.GoogleClientIDs; len(ids) > 0 {
			out["google"] = gin.H{"client_id": ids[0]}
		}
		if id := s.cfg.Social.FacebookAppID; id != "" {
			out["facebook"] = gin.H{"app_id": id, "version": social.FacebookVersion}
		}
		c.JSON(http.StatusOK, out)
	})
	pub.POST("/auth/social", func(c *gin.Context) {
		var req SocialReq
		if !httpx.Bind(c, &req) {
			return
		}
		t, check, err := s.SocialSignIn(c.Request.Context(), c.ClientIP(), c.Request.UserAgent(), req)
		switch {
		case err != nil:
			httpx.Fail(c, err)
		case check != nil:
			c.JSON(http.StatusAccepted, check)
		default:
			c.JSON(http.StatusOK, t)
		}
	})
	pub.POST("/auth/social/confirm", tokens(s.SocialConfirm))
	authed.DELETE("/me/linked-accounts/:provider", func(c *gin.Context) {
		if err := s.Unlink(c.Request.Context(), httpx.P(c), c.Param("provider")); err != nil {
			httpx.Fail(c, err)
			return
		}
		c.Status(http.StatusNoContent)
	})
	authed.POST("/me/contact/code", func(c *gin.Context) {
		var req SendReq
		if !httpx.Bind(c, &req) {
			return
		}
		resp, err := s.SendContactCode(c.Request.Context(), c.ClientIP(), httpx.P(c), req)
		if err != nil {
			httpx.Fail(c, err)
			return
		}
		c.JSON(http.StatusAccepted, resp)
	})
	authed.POST("/me/contact", func(c *gin.Context) {
		var req struct {
			ChallengeID string `json:"challenge_id"`
			Code        string `json:"code"`
		}
		if !httpx.Bind(c, &req) {
			return
		}
		if err := s.AddContact(c.Request.Context(), httpx.P(c), req.ChallengeID, req.Code); err != nil {
			httpx.Fail(c, err)
			return
		}
		c.Status(http.StatusNoContent)
	})

	pub.POST("/auth/refresh", tokens(func(ctx context.Context, ip, ua string, req struct {
		RefreshToken string `json:"refresh_token"`
	}) (Tokens, error) {
		return s.Refresh(ctx, ip, ua, req.RefreshToken)
	}))
	authed.POST("/auth/logout", func(c *gin.Context) {
		if err := s.Logout(c.Request.Context(), httpx.P(c)); err != nil {
			httpx.Fail(c, err)
			return
		}
		c.Status(http.StatusNoContent)
	})
}

// sendCode handles a request for a code that works only for purpose.
func (s *Service) sendCode(purpose Purpose) gin.HandlerFunc {
	return func(c *gin.Context) {
		var req SendReq
		if !httpx.Bind(c, &req) {
			return
		}
		req.Purpose = purpose
		resp, err := s.SendOTP(c.Request.Context(), c.ClientIP(), req)
		if err != nil {
			httpx.Fail(c, err)
			return
		}
		c.JSON(http.StatusAccepted, resp)
	}
}

// tokens handles a request that signs in or renews a session.
func tokens[R any](fn func(ctx context.Context, ip, ua string, req R) (Tokens, error)) gin.HandlerFunc {
	return httpx.Handle(func(c *gin.Context) (Tokens, error) {
		var req R
		if !httpx.Bind(c, &req) {
			return Tokens{}, httpx.ErrHandled
		}
		return fn(c.Request.Context(), c.ClientIP(), c.Request.UserAgent(), req)
	})
}
