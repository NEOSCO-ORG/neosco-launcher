CREATE INDEX deliveries_target_id ON deliveries(target, id);
CREATE INDEX deliveries_incident_event ON deliveries(incident, event) WHERE incident IS NOT NULL;
