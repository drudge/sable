package web

import (
	"context"
	"errors"
	"net/http"

	"github.com/drudge/sable/internal/cluster"
	"github.com/drudge/sable/internal/web/pages"
)

// pqCertificateController is the part of the cluster service behind the
// Cluster page's post-quantum certificates card.
type pqCertificateController interface {
	PQCertificates() (cluster.PQCertificateStatus, error)
	EnablePQCertificates(context.Context) error
}

func (server *Server) pqCertificateView() *pages.ClusterPQView {
	controller, ok := server.cluster.(pqCertificateController)
	if !ok {
		return nil
	}
	status, err := controller.PQCertificates()
	if err != nil {
		return nil
	}
	view := &pages.ClusterPQView{Enabled: status.Enabled, Outdated: status.Outdated}
	for _, node := range status.Nodes {
		view.Nodes = append(view.Nodes, pages.ClusterPQNodeView{Name: node.Name, State: node.State})
	}
	return view
}

func (server *Server) enablePQCertificates(writer http.ResponseWriter, request *http.Request) {
	if !server.clusterAvailable(writer, request) {
		return
	}
	controller, ok := server.cluster.(pqCertificateController)
	if !ok {
		server.renderClusterMutation(writer, request, http.StatusNotImplemented, "", "Post-quantum certificates are unavailable")
		return
	}
	if err := controller.EnablePQCertificates(request.Context()); err != nil {
		status := http.StatusUnprocessableEntity
		if errors.Is(err, cluster.ErrNotPrimary) {
			status = http.StatusConflict
		}
		server.renderClusterMutation(writer, request, status, "", err.Error())
		return
	}
	server.logger.Info("post-quantum cluster certificates turned on", "client", requestClientIP(request))
	server.recordControlPlaneAudit(request, "cluster.pq_certificates.enable", "turned on post-quantum cluster certificates")
	server.renderClusterMutation(writer, request, http.StatusOK, "Post-quantum certificates are on. Each node adds its own within a minute.", "")
}
