-- brewmdm-migration: 313
-- from-digest: e2981dabda168759b385e854a61c5eada65ae0e50672b47c6c55c93f013a0b53
-- to-digest: 2fb820f18c6e5af1733f30c4d8a9c330f714ab0334e1f078e8c3972660918476
CREATE OR REPLACE FUNCTION public.maintain_patch_inventory() RETURNS trigger
LANGUAGE plpgsql SECURITY DEFINER SET search_path=pg_catalog AS $$
DECLARE
    source_sql text;
    changes_sql text;
    affected public.patch_package_versions[];
    empty_devices uuid[];
    prefix_size integer;
    matched integer;
BEGIN
    IF TG_TABLE_NAME='device_homebrew_inventory_current_packages' THEN
        source_sql := $current$
            SELECT p.device_id,p.kind,p.tap_key,p.token,coalesce(p.facts->>'currentVersion','') AS version,
                   1 AS installed,coalesce((p.facts->>'outdated')::boolean,false)::int AS outdated,
                   CASE WHEN coalesce(p.facts->>'currentVersion','')<>'' THEN o.accepted_at END AS observed_at
            FROM %I p JOIN public.homebrew_inventory_observations o USING(device_id,observation_id)
        $current$;
    ELSE
        source_sql := $history$
            SELECT p.device_id,p.kind,p.tap_key,p.token,p.after_facts->>'currentVersion' AS version,
                   0 AS installed,0 AS outdated,o.accepted_at AS observed_at
            FROM %I p JOIN public.homebrew_inventory_observations o
              ON (o.device_id,o.observation_id)=(p.device_id,p.after_observation_id)
            WHERE coalesce(p.after_facts->>'currentVersion','')<>''
        $history$;
    END IF;
    changes_sql := concat_ws(' UNION ALL ',
        CASE WHEN TG_OP<>'INSERT' THEN 'SELECT -1 AS sign,r.* FROM ('||format(source_sql,'patch_old')||') r' END,
        CASE WHEN TG_OP<>'DELETE' THEN 'SELECT 1 AS sign,r.* FROM ('||format(source_sql,'patch_new')||') r' END);
    EXECUTE 'WITH changes AS MATERIALIZED ('||changes_sql||$delta$),
        delta AS MATERIALIZED (
            SELECT kind,tap_key,token,version,sum(sign*installed) AS devices,sum(sign*outdated) AS outdated,
                   min(observed_at) AS observed_at,coalesce(sum(sign) FILTER (WHERE observed_at=earliest),0) AS sightings
            FROM (SELECT c.*,min(observed_at) OVER (PARTITION BY kind,tap_key,token,version) AS earliest
                  FROM changes c) AS ranked GROUP BY 1,2,3,4
        ), versions AS (
            INSERT INTO public.patch_package_versions AS v
            SELECT kind,tap_key,token,version,devices,outdated,observed_at,sightings FROM delta
            ORDER BY kind,tap_key,token,version
            ON CONFLICT (kind,tap_key,token,version) DO UPDATE
            SET devices=v.devices+excluded.devices,outdated=v.outdated+excluded.outdated,
                observed_at=least(v.observed_at,excluded.observed_at),
                first_sightings=CASE
                    WHEN v.observed_at IS NULL OR excluded.observed_at<v.observed_at THEN excluded.first_sightings
                    WHEN excluded.observed_at=v.observed_at THEN v.first_sightings+excluded.first_sightings
                    ELSE v.first_sightings END
            RETURNING v.*
        ), devices AS (
            INSERT INTO public.patch_outdated_devices AS d
            SELECT device_id,sum(sign*outdated) FROM changes
            GROUP BY device_id HAVING sum(sign*outdated)<>0 ORDER BY device_id
            ON CONFLICT (device_id) DO UPDATE SET packages=d.packages+excluded.packages
            RETURNING d.*
        )
        SELECT array_agg(v::public.patch_package_versions)
                 FILTER (WHERE (v.devices=0 AND v.observed_at IS NULL) OR (v.observed_at IS NOT NULL AND v.first_sightings<=0)),
               (SELECT array_agg(device_id) FROM devices WHERE packages=0)
        FROM versions v
    $delta$ INTO affected,empty_devices;
    IF empty_devices IS NOT NULL THEN
        DELETE FROM public.patch_outdated_devices WHERE device_id=ANY(empty_devices);
    END IF;
    IF affected IS NOT NULL THEN
        -- The upsert holds each key. This fresh statement sees the preceding
        -- writer's committed sightings after waiting for its row lock.
        -- A single Mac often shares almost every version with the next
        -- few observations. Start there. A broad retention batch, or a
        -- fleet with many different package sets, benefits from a longer
        -- shared scan. One remaining key goes straight to the exact lookup.
        prefix_size := CASE WHEN TG_TABLE_NAME='device_homebrew_inventory_current_packages' THEN 5 ELSE 256 END;
        LOOP
            -- Exclude the final timestamp so a partial tie is never counted.
            WITH prefix AS MATERIALIZED (
                SELECT o.device_id,o.observation_id,o.accepted_at
                FROM public.homebrew_inventory_observations o
                WHERE o.accepted_at >= (SELECT min(k.observed_at) FROM unnest(affected) k)
                  AND (EXISTS (SELECT FROM public.device_homebrew_inventory_package_changes c
                               WHERE (c.device_id,c.after_observation_id)=(o.device_id,o.observation_id))
                       OR EXISTS (SELECT FROM public.device_homebrew_inventory_current_packages p
                                  WHERE (p.device_id,p.observation_id)=(o.device_id,o.observation_id)))
                ORDER BY o.accepted_at,o.device_id,o.observation_id LIMIT prefix_size
            ), sightings AS (
                SELECT p.*,o.accepted_at
                FROM prefix o CROSS JOIN LATERAL (
                    SELECT c.kind,c.tap_key,c.token,c.after_facts->>'currentVersion' AS version
                    FROM public.device_homebrew_inventory_package_changes c
                    WHERE (c.device_id,c.after_observation_id)=(o.device_id,o.observation_id)
                    UNION ALL
                    SELECT c.kind,c.tap_key,c.token,c.facts->>'currentVersion'
                    FROM public.device_homebrew_inventory_current_packages c
                    WHERE (c.device_id,c.observation_id)=(o.device_id,o.observation_id)
                ) p
                WHERE o.accepted_at < (SELECT max(accepted_at) FROM prefix)
            ), earliest AS (
                SELECT DISTINCT ON (kind,tap_key,token,version) kind,tap_key,token,version,accepted_at,count(*) AS n
                FROM sightings JOIN unnest(affected) k USING(kind,tap_key,token,version)
                WHERE version<>''
                GROUP BY kind,tap_key,token,version,accepted_at
                ORDER BY kind,tap_key,token,version,accepted_at
            )
            UPDATE public.patch_package_versions v SET observed_at=e.accepted_at,first_sightings=e.n
            FROM earliest e
            WHERE (v.kind,v.tap_key,v.token,v.version)=(e.kind,e.tap_key,e.token,e.version);
            GET DIAGNOSTICS matched = ROW_COUNT;
            EXIT WHEN prefix_size=256 OR matched+1>=cardinality(affected);
            prefix_size := 256;
        END LOOP;
        UPDATE public.patch_package_versions v
        SET (observed_at,first_sightings)=(
            SELECT min(first_seen.observed_at),count(*) FROM (
                SELECT s.observed_at FROM public.patch_version_sources s
                WHERE (s.kind,s.tap_key,s.token,s.version)=(k.kind,k.tap_key,k.token,k.version)
                ORDER BY s.observed_at FETCH FIRST 1 ROW WITH TIES
            ) first_seen)
        FROM unnest(affected) k WHERE (v.kind,v.tap_key,v.token,v.version)=(k.kind,k.tap_key,k.token,k.version)
          AND k.version<>'' AND v.first_sightings<=0;
        DELETE FROM public.patch_package_versions v USING unnest(affected) k
        WHERE (v.kind,v.tap_key,v.token,v.version)=(k.kind,k.tap_key,k.token,k.version)
          AND v.devices=0 AND v.observed_at IS NULL;
    END IF;
    RETURN NULL;
END;
$$;
