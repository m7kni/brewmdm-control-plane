package statusfacts

import (
	"io/fs"
	"os"
	"regexp"
	"sort"
	"strconv"
	"strings"
	"testing"
)

// sqlc cannot splice CurrentGenerationFactPredicate into a named query, so every
// sqlc query that reads mdm_declaration_status_facts carries a copy of its text.
// The guards discover sqlc readers and inline Go SQL instead of naming them, so
// a new reader cannot be added without the predicate. They compare it to the
// shared predicate for the reader's own alias, not merely that the text appears
// somewhere in the query.

const statusFactsTable = "mdm_declaration_status_facts"

var (
	queryHeaderPattern = regexp.MustCompile(`(?m)^-- name: (\w+) :\w+\s*$`)
	commentPattern     = regexp.MustCompile(`(?m)--[^\n]*$`)
	deletePattern      = regexp.MustCompile(`(?i)\bDELETE\s+FROM\s+` + statusFactsTable + `\b`)
	insertPattern      = regexp.MustCompile(`(?i)\bINSERT\s+INTO\s+` + statusFactsTable + `\b`)
	readerPattern      = regexp.MustCompile(`(?i)\b(?:FROM|JOIN)\s+` + statusFactsTable + `\b(?:\s+AS\s+(\w+)|\s+(\w+))?`)
	tablePattern       = regexp.MustCompile(`(?i)\b` + statusFactsTable + `\b`)
	nonAliasWords      = map[string]bool{"where": true, "join": true, "left": true, "right": true, "inner": true, "outer": true, "cross": true, "full": true, "on": true, "using": true, "order": true, "group": true, "limit": true, "offset": true, "union": true, "except": true, "intersect": true, "having": true, "window": true, "for": true, "returning": true}
)

func normaliseSQL(value string) string { return strings.Join(strings.Fields(value), " ") }

// statusFactReaders returns, per query name, the aliases under which the query
// reads mdm_declaration_status_facts. A query whose mentions of the table are not
// all an INSERT, a DELETE or a recognised FROM/JOIN reader is reported as a
// problem rather than skipped.
func statusFactReaders(queries map[string]string) (map[string][]string, []string) {
	readers, problems := map[string][]string{}, []string{}
	for name, text := range queries {
		body := commentPattern.ReplaceAllString(text, "")
		mentions := len(tablePattern.FindAllString(body, -1))
		if mentions == 0 {
			continue
		}
		recognised := len(deletePattern.FindAllString(body, -1)) + len(insertPattern.FindAllString(body, -1))
		remainder := deletePattern.ReplaceAllString(body, "")
		for _, match := range readerPattern.FindAllStringSubmatch(remainder, -1) {
			alias := statusFactsTable
			if match[1] != "" {
				alias = match[1]
			} else if match[2] != "" && !nonAliasWords[strings.ToLower(match[2])] {
				alias = match[2]
			}
			readers[name] = append(readers[name], alias)
			recognised++
		}
		if recognised != mentions {
			problems = append(problems, name+": mentions "+statusFactsTable+" in a form the guard does not recognise")
		}
	}
	return readers, problems
}

// orAtTopLevel reports whether clause holds an OR outside any parenthesis.
func orAtTopLevel(clause string) bool {
	depth, found := 0, false
	fields := strings.Fields(strings.NewReplacer("(", " ( ", ")", " ) ").Replace(clause))
	for _, field := range fields {
		switch {
		case field == "(":
			depth++
		case field == ")":
			if depth == 0 {
				// The clause prefix began inside a subquery that has closed.
				found = false
			} else {
				depth--
			}
		case depth == 0 && strings.EqualFold(field, "OR"):
			found = true
		}
	}
	return found
}

// checkStatusFactReaders returns one message per reader that does not carry the
// shared predicate exactly: once per reader of that alias, as its own conjunct of
// a WHERE/ON (preceded by WHERE, ON or AND, never NOT or OR), not widened by an OR
// in the clause around it.
func checkStatusFactReaders(queries map[string]string) []string {
	readers, problems := statusFactReaders(queries)
	names := make([]string, 0, len(readers))
	for name := range readers {
		names = append(names, name)
	}
	sort.Strings(names)
	for _, name := range names {
		body := normaliseSQL(commentPattern.ReplaceAllString(queries[name], ""))
		perAlias := map[string]int{}
		for _, alias := range readers[name] {
			perAlias[alias]++
		}
		for alias, count := range perAlias {
			predicate := normaliseSQL(CurrentGenerationFactPredicate(alias))
			if found := strings.Count(body, predicate); found != count {
				problems = append(problems, name+": reads "+statusFactsTable+" as "+alias+" "+strconv.Itoa(count)+" time(s) but carries CurrentGenerationFactPredicate(\""+alias+"\") "+strconv.Itoa(found)+" time(s)")
				continue
			}
			for offset := 0; ; {
				index := strings.Index(body[offset:], predicate)
				if index < 0 {
					break
				}
				start, end := offset+index, offset+index+len(predicate)
				before := body[:start]
				bound := false
				for _, reader := range readerPattern.FindAllStringSubmatchIndex(body, -1) {
					name := statusFactsTable
					if reader[2] >= 0 {
						name = body[reader[2]:reader[3]]
					} else if reader[4] >= 0 && !nonAliasWords[strings.ToLower(body[reader[4]:reader[5]])] {
						name = body[reader[4]:reader[5]]
					}
					if name == alias && selectScopeAt(body, reader[0]) == selectScopeAt(body, start) {
						bound = true
					}
				}
				if !bound {
					problems = append(problems, name+": predicate for "+alias+" belongs to another SELECT scope")
				}
				if !strings.HasSuffix(before, " AND ") && !strings.HasSuffix(before, " WHERE ") && !strings.HasSuffix(before, " ON ") {
					problems = append(problems, name+": the predicate for "+alias+" is not a WHERE/ON or AND conjunct")
				}
				if !predicateIsPositiveCondition(body, start, end) {
					problems = append(problems, name+": predicate for "+alias+" is not a mandatory positive WHERE/ON condition")
				}
				offset = end
			}
		}
	}
	return problems
}

// clauseTail returns the text after a predicate up to the end of its clause: an
// unmatched ')' or a keyword that starts the next clause.
func clauseTail(rest string) string {
	depth := 0
	for index := 0; index < len(rest); index++ {
		switch rest[index] {
		case '(':
			depth++
		case ')':
			if depth == 0 {
				return rest[:index]
			}
			depth--
		}
		if depth == 0 && rest[index] == ' ' {
			upper := strings.ToUpper(rest[index+1:])
			for _, keyword := range []string{"ORDER BY", "GROUP BY", "LIMIT ", "HAVING ", "UNION ", "RETURNING ", "JOIN ", "LEFT JOIN ", "RIGHT JOIN ", "INNER JOIN ", "CROSS JOIN ", "WHERE "} {
				if strings.HasPrefix(upper, keyword) {
					return rest[:index]
				}
			}
		}
	}
	return rest
}

func loadSQLCQueries(t *testing.T) map[string]string {
	t.Helper()
	queries := map[string]string{}
	root, err := os.OpenRoot("../../../db/queries")
	if err != nil {
		t.Fatal(err)
	}
	defer func() {
		if err := root.Close(); err != nil {
			t.Error(err)
		}
	}()
	files := root.FS()
	err = fs.WalkDir(files, ".", func(path string, entry fs.DirEntry, walkErr error) error {
		if walkErr != nil || entry.IsDir() || !strings.HasSuffix(path, ".sql") {
			return walkErr
		}
		source, err := fs.ReadFile(files, path)
		if err != nil {
			return err
		}
		text := string(source)
		headers := queryHeaderPattern.FindAllStringSubmatchIndex(text, -1)
		for index, header := range headers {
			end := len(text)
			if index+1 < len(headers) {
				end = headers[index+1][0]
			}
			queries[text[header[2]:header[3]]] = text[header[0]:end]
		}
		return nil
	})
	if err != nil {
		t.Fatal(err)
	}
	return queries
}

func TestSQLCStatusFactReadersCarryTheSharedGenerationPredicate(t *testing.T) {
	queries := loadSQLCQueries(t)
	readers, _ := statusFactReaders(queries)
	// A silent parser regression must not turn the guard into a pass: the two
	// device-tab readers are known to exist.
	for _, name := range []string{"ListMDMDeclarativeReadStatusFacts", "GetMDMDeclarativeReadStatusFactBudget"} {
		if len(readers[name]) != 2 || !strings.Contains(normaliseSQL(queries[name]), normaliseSQL(UsableStatusFactPredicate("facts"))) {
			t.Fatalf("reader %s does not use the shared fact and item-error predicates", name)
		}
	}
	if problems := checkStatusFactReaders(queries); len(problems) > 0 {
		t.Fatalf("sqlc readers of %s drifted from CurrentGenerationFactPredicate:\n%s", statusFactsTable, strings.Join(problems, "\n"))
	}
}

// The guard must reject the shapes a containment check accepts.
func TestSQLCStatusFactReaderGuardRejectsDriftedReaders(t *testing.T) {
	predicate := func(alias string) string { return CurrentGenerationFactPredicate(alias) }
	good := "-- name: A :many\nSELECT 1 FROM mdm_declaration_status_facts AS facts WHERE facts.enrolment_id = $1\n AND " + predicate("facts") + "\nORDER BY 1;\n"
	if problems := checkStatusFactReaders(map[string]string{"A": good}); len(problems) != 0 {
		t.Fatalf("a correct reader was rejected: %v", problems)
	}
	for label, query := range map[string]string{
		"select subquery":                 "SELECT (SELECT true WHERE true AND " + predicate("facts") + ") FROM mdm_declaration_status_facts facts;",
		"select list":                     "SELECT true AND " + predicate("facts") + " FROM mdm_declaration_status_facts facts;",
		"negated parentheses":             "SELECT 1 FROM mdm_declaration_status_facts facts WHERE NOT (true AND " + predicate("facts") + ");",
		"outer disjunction":               "SELECT 1 FROM mdm_declaration_status_facts facts WHERE (true AND " + predicate("facts") + ") OR true;",
		"no predicate":                    "-- name: A :many\nSELECT 1 FROM mdm_declaration_status_facts AS facts WHERE facts.enrolment_id = $1;\n",
		"negated":                         "-- name: A :many\nSELECT 1 FROM mdm_declaration_status_facts AS facts WHERE facts.enrolment_id = $1\n AND NOT " + predicate("facts") + ";\n",
		"widened by OR":                   "-- name: A :many\nSELECT 1 FROM mdm_declaration_status_facts AS facts WHERE facts.enrolment_id = $1\n AND " + predicate("facts") + " OR facts.path = 'x';\n",
		"widened after a closed subquery": "-- name: A :many\nSELECT 1 FROM mdm_declaration_status_facts AS facts WHERE facts.path IN (SELECT 1 FROM t WHERE y)\n AND " + predicate("facts") + " OR facts.path = 'x';\n",
		"wrong alias":                     "-- name: A :many\nSELECT 1 FROM mdm_declaration_status_facts AS facts WHERE facts.enrolment_id = $1\n AND " + predicate("other") + ";\n",
		"altered text":                    "-- name: A :many\nSELECT 1 FROM mdm_declaration_status_facts AS facts WHERE facts.enrolment_id = $1\n AND " + strings.Replace(predicate("facts"), "IS NOT NULL", "IS NULL", 1) + ";\n",
		"join without it":                 "-- name: A :many\nSELECT 1 FROM mdm_enrolments e JOIN mdm_declaration_status_facts AS facts ON facts.enrolment_id = e.id;\n",
		"unrecognised form":               "-- name: A :many\nSELECT 1 FROM mdm_enrolments e, mdm_declaration_status_facts facts WHERE facts.enrolment_id = e.id;\n",
	} {
		if problems := checkStatusFactReaders(map[string]string{"A": query}); len(problems) == 0 {
			t.Errorf("%s: a drifted reader was accepted", label)
		}
	}
	// A guarded reader does not excuse an unguarded one in another query.
	extra := map[string]string{"A": good, "B": "-- name: B :many\nSELECT 1 FROM mdm_declaration_status_facts f WHERE f.enrolment_id = $1;\n"}
	if problems := checkStatusFactReaders(extra); len(problems) != 1 || !strings.HasPrefix(problems[0], "B:") {
		t.Fatalf("an unguarded second reader was not isolated: %v", problems)
	}
	// Writers are not readers.
	writers := "-- name: W :exec\nDELETE FROM mdm_declaration_status_facts WHERE enrolment_id = $1;\n-- name: I :exec\nINSERT INTO mdm_declaration_status_facts (enrolment_id) VALUES ($1);\n"
	if problems := checkStatusFactReaders(map[string]string{"W": writers}); len(problems) != 0 {
		t.Fatalf("writers were treated as readers: %v", problems)
	}
}
