-- HTTP Stats : plugin sans traitement des requêtes.
-- Toute l'analyse est faite dans l'interface web (dossier ui/) à partir des logs
-- d'accès ; ce module existe pour que le plugin soit chargé normalement.
local class = require "middleclass"
local plugin = require "bunkerweb.plugin"

local httpstats = class("httpstats", plugin)

function httpstats:initialize(ctx)
	plugin.initialize(self, "httpstats", ctx)
end

return httpstats
