package infra

import (
	"net/http"

	"github.com/aitmaganbetov/admintwin/pkg/httpapi"
	"github.com/aitmaganbetov/admintwin/pkg/identity"
)

// Routes публикует API раздела «Инфраструктура → Оборудование и ВМ».
func (s *Service) Routes(r *httpapi.Router) {
	ok := func(w http.ResponseWriter, status int, v any) { httpapi.WriteJSON(w, status, v) }
	r.Handle("GET /api/v1/infra/catalog", func(w http.ResponseWriter, req *http.Request, a identity.Actor) {
		if err := requireView(a); err != nil {
			httpapi.Fail(w, req, err)
			return
		}
		store := "none"
		if s.secrets != nil {
			store = s.secrets.Kind()
		}
		ok(w, 200, map[string]any{"object_types": Catalog, "profile_kinds": ProfileKinds, "secret_store": store, "collector_version": CollectorVersion})
	})

	// --- профили доступа
	r.Handle("GET /api/v1/infra/profiles", func(w http.ResponseWriter, req *http.Request, a identity.Actor) {
		items, err := s.ListProfiles(a)
		if err != nil {
			httpapi.Fail(w, req, err)
			return
		}
		ok(w, 200, map[string]any{"items": items})
	})
	r.Handle("POST /api/v1/infra/profiles", func(w http.ResponseWriter, req *http.Request, a identity.Actor) {
		var in ProfileInput
		if err := httpapi.Decode(req, &in); err != nil {
			httpapi.Fail(w, req, err)
			return
		}
		p, err := s.CreateProfile(req.Context(), a, in)
		if err != nil {
			httpapi.Fail(w, req, err)
			return
		}
		ok(w, http.StatusCreated, p)
	})
	r.Handle("DELETE /api/v1/infra/profiles/{id}", func(w http.ResponseWriter, req *http.Request, a identity.Actor) {
		if err := s.DeleteProfile(req.Context(), a, req.PathValue("id")); err != nil {
			httpapi.Fail(w, req, err)
			return
		}
		w.WriteHeader(http.StatusNoContent)
	})

	// --- подключения (мастер)
	r.Handle("POST /api/v1/infra/connections/test", func(w http.ResponseWriter, req *http.Request, a identity.Actor) {
		var in ConnInput
		if err := httpapi.Decode(req, &in); err != nil {
			httpapi.Fail(w, req, err)
			return
		}
		res, err := s.Test(req.Context(), a, in)
		if err != nil {
			httpapi.Fail(w, req, err)
			return
		}
		ok(w, 200, res)
	})
	r.Handle("GET /api/v1/infra/connections", func(w http.ResponseWriter, req *http.Request, a identity.Actor) {
		items, err := s.ListConnections(a)
		if err != nil {
			httpapi.Fail(w, req, err)
			return
		}
		ok(w, 200, map[string]any{"items": items})
	})
	r.Handle("POST /api/v1/infra/connections", func(w http.ResponseWriter, req *http.Request, a identity.Actor) {
		var in ConnInput
		if err := httpapi.Decode(req, &in); err != nil {
			httpapi.Fail(w, req, err)
			return
		}
		c, job, err := s.Save(req.Context(), a, in)
		if err != nil {
			httpapi.Fail(w, req, err)
			return
		}
		ok(w, http.StatusAccepted, map[string]any{"connection": c, "job": job})
	})
	r.Handle("GET /api/v1/infra/connections/{id}", func(w http.ResponseWriter, req *http.Request, a identity.Actor) {
		c, err := s.GetConnection(a, req.PathValue("id"))
		if err != nil {
			httpapi.Fail(w, req, err)
			return
		}
		ok(w, 200, c)
	})
	r.Handle("PUT /api/v1/infra/connections/{id}", func(w http.ResponseWriter, req *http.Request, a identity.Actor) {
		var in ConnInput
		if err := httpapi.Decode(req, &in); err != nil {
			httpapi.Fail(w, req, err)
			return
		}
		c, err := s.Update(a, req.PathValue("id"), in)
		if err != nil {
			httpapi.Fail(w, req, err)
			return
		}
		ok(w, 200, c)
	})
	r.Handle("DELETE /api/v1/infra/connections/{id}", func(w http.ResponseWriter, req *http.Request, a identity.Actor) {
		if err := s.DeleteConnection(a, req.PathValue("id")); err != nil {
			httpapi.Fail(w, req, err)
			return
		}
		w.WriteHeader(http.StatusNoContent)
	})
	r.Handle("POST /api/v1/infra/connections/{id}/discover", func(w http.ResponseWriter, req *http.Request, a identity.Actor) {
		job, err := s.Rediscover(req.Context(), a, req.PathValue("id"))
		if err != nil {
			httpapi.Fail(w, req, err)
			return
		}
		ok(w, http.StatusAccepted, job)
	})

	// --- реестр объектов
	r.Handle("GET /api/v1/infra/objects", func(w http.ResponseWriter, req *http.Request, a identity.Actor) {
		q := req.URL.Query()
		items, err := s.Objects(a, ObjectFilter{Category: q.Get("category"), State: q.Get("state"), Query: q.Get("q"), All: q.Get("all") == "true"})
		if err != nil {
			httpapi.Fail(w, req, err)
			return
		}
		ok(w, 200, map[string]any{"items": items})
	})
	r.Handle("GET /api/v1/infra/objects/{id}", func(w http.ResponseWriter, req *http.Request, a identity.Actor) {
		d, err := s.Object(a, req.PathValue("id"))
		if err != nil {
			httpapi.Fail(w, req, err)
			return
		}
		ok(w, 200, d)
	})
	r.Handle("POST /api/v1/infra/objects/{id}/check", func(w http.ResponseWriter, req *http.Request, a identity.Actor) {
		o, err := s.Check(req.Context(), a, req.PathValue("id"))
		if err != nil {
			httpapi.Fail(w, req, err)
			return
		}
		ok(w, 200, o)
	})

	r.Handle("PUT /api/v1/infra/objects/{id}/classification", func(w http.ResponseWriter, req *http.Request, a identity.Actor) {
		var in ClassificationInput
		if err := httpapi.Decode(req, &in); err != nil {
			httpapi.Fail(w, req, err)
			return
		}
		o, err := s.Classify(a, req.PathValue("id"), in)
		if err != nil {
			httpapi.Fail(w, req, err)
			return
		}
		ok(w, 200, o)
	})

	// --- агенты сбора
	r.Handle("GET /api/v1/infra/collectors", func(w http.ResponseWriter, req *http.Request, a identity.Actor) {
		out, err := s.Collectors(a)
		if err != nil {
			httpapi.Fail(w, req, err)
			return
		}
		ok(w, 200, out)
	})
	r.Handle("POST /api/v1/infra/collectors/enrollment-tokens", func(w http.ResponseWriter, req *http.Request, a identity.Actor) {
		var in EnrollInput
		if err := httpapi.Decode(req, &in); err != nil {
			httpapi.Fail(w, req, err)
			return
		}
		res, err := s.CreateEnrollment(a, in)
		if err != nil {
			httpapi.Fail(w, req, err)
			return
		}
		w.Header().Set("Cache-Control", "no-store")
		ok(w, http.StatusCreated, res)
	})
	// Публичные маршруты агента: аутентификация — регистрационным токеном / учёткой агента, не пользователем.
	r.Public("POST /api/v1/collectors/register", func(w http.ResponseWriter, req *http.Request) {
		var in RegisterInput
		if err := httpapi.Decode(req, &in); err != nil {
			httpapi.Fail(w, req, err)
			return
		}
		res, err := s.Register(in)
		if err != nil {
			httpapi.Fail(w, req, err)
			return
		}
		w.Header().Set("Cache-Control", "no-store")
		ok(w, http.StatusCreated, res)
	})
	r.Public("POST /api/v1/collectors/heartbeat", func(w http.ResponseWriter, req *http.Request) {
		c, err := s.authCollector(req)
		if err != nil {
			httpapi.Fail(w, req, err)
			return
		}
		var in HeartbeatInput
		if err := httpapi.Decode(req, &in); err != nil {
			httpapi.Fail(w, req, err)
			return
		}
		res, err := s.Heartbeat(req.Context(), c, in)
		if err != nil {
			httpapi.Fail(w, req, err)
			return
		}
		ok(w, 200, res)
	})
}
