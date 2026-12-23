/*
Technitium DNS Server
Copyright (C) 2026  Shreyas Zare (shreyas@technitium.com)

This program is free software: you can redistribute it and/or modify
it under the terms of the GNU General Public License as published by
the Free Software Foundation, either version 3 of the License, or
(at your option) any later version.

This program is distributed in the hope that it will be useful,
but WITHOUT ANY WARRANTY; without even the implied warranty of
MERCHANTABILITY or FITNESS FOR A PARTICULAR PURPOSE.  See the
GNU General Public License for more details.

You should have received a copy of the GNU General Public License
along with this program.  If not, see <http://www.gnu.org/licenses/>.

*/

using DnsServerCore.ApplicationCommon;
using Microsoft.Data.Sqlite;
using Nelknet.LibSQL.Data;
using System;
using System.Collections.Generic;
using System.Data;
using System.Data.Common;
using System.Globalization;
using System.IO;
using System.Net;
using System.Net.Http;
using System.Text.Json;
using System.Threading;
using System.Threading.Channels;
using System.Threading.Tasks;
using TechnitiumLibrary;
using TechnitiumLibrary.Net.Dns;
using TechnitiumLibrary.Net.Dns.ResourceRecords;

namespace QueryLogsSqlite
{
    public sealed class App : IDnsApplication, IDnsQueryLogger, IDnsQueryLogs
    {
        #region variables

        readonly static JsonDocumentOptions _jsonParseOptions = new JsonDocumentOptions() { CommentHandling = JsonCommentHandling.Skip };

        const string TIMESTAMP_FORMAT = "yyyy-MM-dd HH:mm:ss.FFFFFFF";

        IDnsServer? _dnsServer;

        bool _enableLogging;
        int _maxQueueSize;
        int _maxLogDays;
        int _maxLogRecords;
        bool _enableVacuum;
        bool _useInMemoryDb;
        DatabaseEngine _databaseEngine;
        string? _connectionString;

        SqliteConnection? _inMemoryConnection;
        readonly Lazy<HttpClient> _libSqlHttpClient = new Lazy<HttpClient>(CreateLibSqlHttpClient);

        Channel<LogEntry>? _channel;
        ChannelWriter<LogEntry>? _channelWriter;
        Thread? _consumerThread;
        const int BULK_INSERT_COUNT = 1000;
        const int BULK_INSERT_ERROR_DELAY = 10000;
        const int BULK_REMOVE_COUNT = 10000;

        readonly Timer _cleanupTimer;
        const int CLEAN_UP_TIMER_INITIAL_INTERVAL = 5 * 1000;
        const int CLEAN_UP_TIMER_PERIODIC_INTERVAL = 15 * 60 * 1000;

        #endregion

        #region constructor

        public App()
        {
            _cleanupTimer = new Timer(async delegate (object? state)
            {
                try
                {
                    await using (DbConnection connection = CreateConnection())
                    {
                        await connection.OpenAsync();

                        bool doVacuum = false;

                        if (_maxLogRecords > 0)
                        {
                            int totalRecords;

                            await using (DbCommand command = CreateCommand(connection))
                            {
                                command.CommandText = "SELECT Count(*) FROM dns_logs;";

                                totalRecords = Convert.ToInt32(await command.ExecuteScalarAsync());
                            }

                            int recordsToRemove = totalRecords - _maxLogRecords;
                            if (recordsToRemove > 0)
                            {
                                await BatchRemove(recordsToRemove);
                                doVacuum = true;
                            }
                        }

                        if (_maxLogDays > 0)
                        {
                            int recordsToRemove;

                            await using (DbCommand command = CreateCommand(connection))
                            {
                                command.CommandText = "SELECT Count(*) FROM dns_logs WHERE timestamp < @timestamp;";

                                AddParameter(command, "@timestamp", DbType.String, DateTime.UtcNow.AddDays(_maxLogDays * -1).ToString(TIMESTAMP_FORMAT, CultureInfo.InvariantCulture));

                                recordsToRemove = Convert.ToInt32(await command.ExecuteScalarAsync());
                            }

                            if (recordsToRemove > 0)
                            {
                                await BatchRemove(recordsToRemove);
                                doVacuum = true;
                            }
                        }

                        async Task BatchRemove(int recordsToRemove)
                        {
                            int batchToRemove;

                            while (recordsToRemove > 0)
                            {
                                batchToRemove = Math.Min(recordsToRemove, BULK_REMOVE_COUNT);

                                await using (DbCommand command = CreateCommand(connection))
                                {
                                    command.CommandText = $"DELETE FROM dns_logs WHERE dlid IN (SELECT dlid FROM dns_logs ORDER BY dlid LIMIT {batchToRemove});";

                                    await command.ExecuteNonQueryAsync();
                                }

                                recordsToRemove -= batchToRemove;
                            }
                        }

                        // VACUUM is only supported on standard SQLite databases. Remote libSQL servers do not support it.
                        if (_enableVacuum && doVacuum && (_databaseEngine == DatabaseEngine.Sqlite))
                        {
                            await using (DbCommand command = CreateCommand(connection))
                            {
                                command.CommandText = "VACUUM;";

                                await command.ExecuteNonQueryAsync();
                            }
                        }
                    }
                }
                catch (Exception ex)
                {
                    _dnsServer?.WriteLog(ex);
                }
                finally
                {
                    try
                    {
                        _cleanupTimer?.Change(CLEAN_UP_TIMER_PERIODIC_INTERVAL, Timeout.Infinite);
                    }
                    catch (ObjectDisposedException)
                    { }
                }
            });
        }

        #endregion

        #region IDisposable

        bool _disposed;

        public void Dispose()
        {
            if (_disposed)
                return;

            _enableLogging = false; //turn off logging

            _cleanupTimer?.Dispose();

            StopChannel();

            if (_inMemoryConnection is not null)
            {
                _inMemoryConnection.Dispose();
                _inMemoryConnection = null;
            }

            SqliteConnection.ClearAllPools(); //close db file

            if (_libSqlHttpClient.IsValueCreated)
                _libSqlHttpClient.Value.Dispose();

            _disposed = true;
            GC.SuppressFinalize(this);
        }

        #endregion

        #region private

        private static HttpClient CreateLibSqlHttpClient()
        {
            SocketsHttpHandler handler = new SocketsHttpHandler
            {
                ConnectTimeout = TimeSpan.FromSeconds(15),
                PooledConnectionLifetime = TimeSpan.FromMinutes(15),
                UseCookies = false
            };

            HttpClient httpClient = new HttpClient(handler)
            {
                Timeout = TimeSpan.FromMinutes(5)
            };

            httpClient.DefaultRequestHeaders.UserAgent.ParseAdd("Nelknet.LibSQL/1.0");
            return httpClient;
        }

        private DbConnection CreateConnection()
        {
            if (_databaseEngine == DatabaseEngine.LibSQL)
                return new LibSQLConnection(_connectionString!, _libSqlHttpClient.Value);

            return new SqliteConnection(_connectionString!);
        }

        private DbCommand CreateCommand(DbConnection connection)
        {
            DbCommand command = connection.CreateCommand();

            // Remote libSQL requests use a longer timeout configured on the app's HttpClient instead of the provider's 30 second command timeout.
            if (_databaseEngine == DatabaseEngine.LibSQL)
                command.CommandTimeout = 0;

            return command;
        }

        private static DbParameter AddParameter(DbCommand command, string name, DbType dbType, object? value)
        {
            DbParameter parameter = command.CreateParameter();
            parameter.ParameterName = name;
            parameter.DbType = dbType;
            parameter.Value = value ?? DBNull.Value;
            command.Parameters.Add(parameter);
            return parameter;
        }

        private void StartNewChannel(int maxQueueSize)
        {
            ChannelWriter<LogEntry>? existingChannelWriter = _channelWriter;

            //start new channel and consumer thread
            BoundedChannelOptions options = new BoundedChannelOptions(maxQueueSize);
            options.SingleWriter = true;
            options.SingleReader = true;
            options.FullMode = BoundedChannelFullMode.DropWrite;

            _channel = Channel.CreateBounded<LogEntry>(options);
            _channelWriter = _channel.Writer;
            ChannelReader<LogEntry> channelReader = _channel.Reader;

            _consumerThread = new Thread(async delegate ()
            {
                try
                {
                    List<LogEntry> logs = new List<LogEntry>(BULK_INSERT_COUNT);

                    while (!_disposed && await channelReader.WaitToReadAsync())
                    {
                        while (!_disposed && (logs.Count < BULK_INSERT_COUNT) && channelReader.TryRead(out LogEntry log))
                        {
                            logs.Add(log);
                        }

                        if (logs.Count < 1)
                            continue;

                        await BulkInsertLogsAsync(logs);

                        logs.Clear();
                    }
                }
                catch (Exception ex)
                {
                    _dnsServer?.WriteLog(ex);
                }
            });

            _consumerThread.Name = GetType().Name;
            _consumerThread.IsBackground = true;
            _consumerThread.Start();

            //complete old channel to stop its consumer thread
            existingChannelWriter?.TryComplete();
        }

        private void StopChannel()
        {
            _channel?.Writer.TryComplete();
        }

        private object?[] GetInsertValues(LogEntry log)
        {
            DnsServerResponseType responseType;

            if (log.Response.Tag == null)
                responseType = DnsServerResponseType.Recursive;
            else
                responseType = (DnsServerResponseType)log.Response.Tag;

            double? responseRtt = null;
            if ((responseType == DnsServerResponseType.Recursive) && (log.Response.Metadata is not null))
                responseRtt = log.Response.Metadata.RoundTripTime;

            string? qname = null;
            int? qtype = null;
            int? qclass = null;

            if (log.Request.Question.Count > 0)
            {
                DnsQuestionRecord query = log.Request.Question[0];

                qname = query.Name.ToLowerInvariant();
                qtype = (int)query.Type;
                qclass = (int)query.Class;
            }

            string? answer;

            if (log.Response.Answer.Count == 0)
            {
                if (log.Response.Truncation)
                    answer = "[TRUNCATED]";
                else
                    answer = null;
            }
            else if ((log.Response.Answer.Count > 2) && log.Response.IsZoneTransfer)
            {
                answer = "[ZONE TRANSFER]";
            }
            else
            {
                answer = null;

                foreach (DnsResourceRecord record in log.Response.Answer)
                {
                    if (answer is null)
                        answer = record.Type.ToString() + " " + record.RDATA.ToString();
                    else
                        answer += ", " + record.Type.ToString() + " " + record.RDATA.ToString();
                }
            }

            return new object?[]
            {
                _dnsServer?.ServerDomain,
                log.Timestamp.ToString(TIMESTAMP_FORMAT, CultureInfo.InvariantCulture),
                log.RemoteEP.Address.ToString(),
                (int)log.Protocol,
                (int)responseType,
                responseRtt,
                (int)log.Response.RCODE,
                qname,
                qtype,
                qclass,
                answer
            };
        }

        private static string ToSqlLiteral(object? value)
        {
            if (value is null || value is DBNull)
                return "NULL";

            if (value is string str)
                return "'" + str.Replace("'", "''") + "'";

            if (value is double dbl)
            {
                if (double.IsNaN(dbl) || double.IsInfinity(dbl))
                    return "NULL";

                return dbl.ToString("R", CultureInfo.InvariantCulture);
            }

            return Convert.ToString(value, CultureInfo.InvariantCulture) ?? "NULL";
        }

        private async Task BulkInsertLogsAsync(List<LogEntry> logs)
        {
            try
            {
                await using (DbConnection connection = CreateConnection())
                {
                    await connection.OpenAsync();

                    if (_databaseEngine == DatabaseEngine.LibSQL)
                    {
                        // Send the whole batch as a single Hrana transactional batch request to avoid one HTTP round trip per row.
                        List<string> statements = new List<string>(logs.Count);

                        foreach (LogEntry log in logs)
                        {
                            object?[] values = GetInsertValues(log);
                            string[] literals = new string[values.Length];

                            for (int i = 0; i < values.Length; i++)
                                literals[i] = ToSqlLiteral(values[i]);

                            statements.Add("INSERT INTO dns_logs (server, timestamp, client_ip, protocol, response_type, response_rtt, rcode, qname, qtype, qclass, answer) VALUES (" + string.Join(", ", literals) + ");");
                        }

                        await using (LibSQLCommand command = (LibSQLCommand)CreateCommand(connection))
                        {
                            await command.ExecuteTransactionalBatchAsync(statements.ToArray());
                        }
                    }
                    else
                    {
                        await using (DbTransaction transaction = await connection.BeginTransactionAsync())
                        {
                            await using (DbCommand command = CreateCommand(connection))
                            {
                                command.Transaction = transaction;
                                command.CommandText = "INSERT INTO dns_logs (server, timestamp, client_ip, protocol, response_type, response_rtt, rcode, qname, qtype, qclass, answer) VALUES (@server, @timestamp, @client_ip, @protocol, @response_type, @response_rtt, @rcode, @qname, @qtype, @qclass, @answer);";

                                DbParameter paramServer = AddParameter(command, "@server", DbType.String, null);
                                DbParameter paramTimestamp = AddParameter(command, "@timestamp", DbType.String, null);
                                DbParameter paramClientIp = AddParameter(command, "@client_ip", DbType.String, null);
                                DbParameter paramProtocol = AddParameter(command, "@protocol", DbType.Int32, null);
                                DbParameter paramResponseType = AddParameter(command, "@response_type", DbType.Int32, null);
                                DbParameter paramResponseRtt = AddParameter(command, "@response_rtt", DbType.Double, null);
                                DbParameter paramRcode = AddParameter(command, "@rcode", DbType.Int32, null);
                                DbParameter paramQname = AddParameter(command, "@qname", DbType.String, null);
                                DbParameter paramQtype = AddParameter(command, "@qtype", DbType.Int32, null);
                                DbParameter paramQclass = AddParameter(command, "@qclass", DbType.Int32, null);
                                DbParameter paramAnswer = AddParameter(command, "@answer", DbType.String, null);

                                foreach (LogEntry log in logs)
                                {
                                    object?[] values = GetInsertValues(log);

                                    for (int i = 0; i < values.Length; i++)
                                        command.Parameters[i].Value = values[i] ?? DBNull.Value;

                                    await command.ExecuteNonQueryAsync();
                                }

                                await transaction.CommitAsync();
                            }
                        }
                    }
                }
            }
            catch (Exception ex)
            {
                _dnsServer?.WriteLog(ex);

                await Task.Delay(BULK_INSERT_ERROR_DELAY);
            }
        }

        #endregion

        #region public

        public async Task InitializeAsync(IDnsServer dnsServer, string? config)
        {
            _dnsServer = dnsServer;

            if (config is null)
                throw new InvalidOperationException();

            using JsonDocument jsonDocument = JsonDocument.Parse(config, _jsonParseOptions);
            JsonElement jsonConfig = jsonDocument.RootElement;

            bool enableLogging = jsonConfig.GetPropertyValue("enableLogging", true);
            int maxQueueSize = jsonConfig.GetPropertyValue("maxQueueSize", 200000);
            _maxLogDays = jsonConfig.GetPropertyValue("maxLogDays", 0);
            _maxLogRecords = jsonConfig.GetPropertyValue("maxLogRecords", 0);
            _enableVacuum = jsonConfig.GetPropertyValue("enableVacuum", false);
            _useInMemoryDb = jsonConfig.GetPropertyValue("useInMemoryDb", false);

            string databaseType = jsonConfig.GetPropertyValue("databaseType", "sqlite");

            if (databaseType.Equals("sqlite", StringComparison.OrdinalIgnoreCase))
            {
                _databaseEngine = DatabaseEngine.Sqlite;
            }
            else if (databaseType.Equals("libsql", StringComparison.OrdinalIgnoreCase))
            {
                _databaseEngine = DatabaseEngine.LibSQL;
            }
            else
            {
                throw new InvalidOperationException($"Invalid 'databaseType' value '{databaseType}'. Supported values are 'sqlite' and 'libsql'.");
            }

            if (_databaseEngine == DatabaseEngine.LibSQL)
            {
                if (_inMemoryConnection is not null)
                {
                    await _inMemoryConnection.DisposeAsync();
                    _inMemoryConnection = null;
                }

                string libsqlConnectionString = jsonConfig.GetPropertyValue("libsqlConnectionString", "");

                if (string.IsNullOrWhiteSpace(libsqlConnectionString))
                {
                    string libsqlUrl = jsonConfig.GetPropertyValue("libsqlUrl", "");

                    if (string.IsNullOrWhiteSpace(libsqlUrl))
                        throw new InvalidOperationException("The 'libsqlUrl' config option is required when 'databaseType' is set to 'libsql'.");

                    string libsqlAuthToken = jsonConfig.GetPropertyValue("libsqlAuthToken", "");

                    LibSQLConnectionStringBuilder builder = new LibSQLConnectionStringBuilder
                    {
                        DataSource = libsqlUrl
                    };

                    if (!string.IsNullOrWhiteSpace(libsqlAuthToken))
                        builder.AuthToken = libsqlAuthToken;

                    libsqlConnectionString = builder.ConnectionString;
                }

                if (_connectionString is not null)
                    SqliteConnection.ClearAllPools(); //close previous sqlite db file, if any

                _connectionString = libsqlConnectionString;
            }
            else
            {
                if (_useInMemoryDb)
                {
                    if (_inMemoryConnection is null)
                    {
                        SqliteConnection.ClearAllPools(); //close db file, if any

                        _connectionString = "Data Source=QueryLogs;Mode=Memory;Cache=Shared";

                        _inMemoryConnection = new SqliteConnection(_connectionString);
                        await _inMemoryConnection.OpenAsync();
                    }
                }
                else
                {
                    if (_inMemoryConnection is not null)
                    {
                        await _inMemoryConnection.DisposeAsync();
                        _inMemoryConnection = null;
                    }

                    string sqliteDbPath = jsonConfig.GetPropertyValue("sqliteDbPath", "querylogs.db");
                    string connectionString = jsonConfig.GetPropertyValue("connectionString", "Data Source='{sqliteDbPath}'; Cache=Shared;");

                    if (!Path.IsPathRooted(sqliteDbPath))
                        sqliteDbPath = Path.Combine(_dnsServer.ApplicationFolder, sqliteDbPath);

                    connectionString = connectionString.Replace("{sqliteDbPath}", sqliteDbPath);

                    if ((_connectionString is not null) && !_connectionString.Equals(connectionString, StringComparison.Ordinal))
                        SqliteConnection.ClearAllPools(); //close previous db file

                    _connectionString = connectionString;
                }
            }

            await using (DbConnection connection = CreateConnection())
            {
                await connection.OpenAsync();

                await using (DbCommand command = CreateCommand(connection))
                {
                    command.CommandText = @"
CREATE TABLE IF NOT EXISTS dns_logs
(
    dlid INTEGER PRIMARY KEY AUTOINCREMENT,
    server VARCHAR(255),
    timestamp DATETIME NOT NULL,
    client_ip VARCHAR(39) NOT NULL,
    protocol TINYINT UNSIGNED NOT NULL,
    response_type TINYINT NOT NULL,
    response_rtt REAL,
    rcode TINYINT NOT NULL,
    qname VARCHAR(255),
    qtype SMALLINT UNSIGNED,
    qclass SMALLINT,
    answer VARCHAR(4000)
);
";
                    await command.ExecuteNonQueryAsync();
                }

                try
                {
                    await using (DbCommand command = CreateCommand(connection))
                    {
                        command.CommandText = "ALTER TABLE dns_logs ADD COLUMN response_rtt REAL;";
                        await command.ExecuteNonQueryAsync();
                    }
                }
                catch
                { }

                try
                {
                    await using (DbCommand command = CreateCommand(connection))
                    {
                        command.CommandText = "ALTER TABLE dns_logs ADD COLUMN server VARCHAR(255);";
                        await command.ExecuteNonQueryAsync();
                    }
                }
                catch
                { }

                await using (DbCommand command = CreateCommand(connection))
                {
                    command.CommandText = "CREATE INDEX IF NOT EXISTS index_server ON dns_logs (server);";
                    await command.ExecuteNonQueryAsync();
                }

                // Backfill rows created before the server column existed so they remain visible after upgrading.
                if (!string.IsNullOrEmpty(_dnsServer?.ServerDomain))
                {
                    await using (DbCommand command = CreateCommand(connection))
                    {
                        command.CommandText = "UPDATE dns_logs SET server = @server WHERE server IS NULL;";
                        AddParameter(command, "@server", DbType.String, _dnsServer.ServerDomain);

                        await command.ExecuteNonQueryAsync();
                    }
                }

                await using (DbCommand command = CreateCommand(connection))
                {
                    command.CommandText = "CREATE INDEX IF NOT EXISTS index_timestamp ON dns_logs (timestamp);";
                    await command.ExecuteNonQueryAsync();
                }

                await using (DbCommand command = CreateCommand(connection))
                {
                    command.CommandText = "CREATE INDEX IF NOT EXISTS index_client_ip ON dns_logs (client_ip);";
                    await command.ExecuteNonQueryAsync();
                }

                await using (DbCommand command = CreateCommand(connection))
                {
                    command.CommandText = "CREATE INDEX IF NOT EXISTS index_protocol ON dns_logs (protocol);";
                    await command.ExecuteNonQueryAsync();
                }

                await using (DbCommand command = CreateCommand(connection))
                {
                    command.CommandText = "CREATE INDEX IF NOT EXISTS index_response_type ON dns_logs (response_type);";
                    await command.ExecuteNonQueryAsync();
                }

                await using (DbCommand command = CreateCommand(connection))
                {
                    command.CommandText = "CREATE INDEX IF NOT EXISTS index_rcode ON dns_logs (rcode);";
                    await command.ExecuteNonQueryAsync();
                }

                await using (DbCommand command = CreateCommand(connection))
                {
                    command.CommandText = "CREATE INDEX IF NOT EXISTS index_qname ON dns_logs (qname);";
                    await command.ExecuteNonQueryAsync();
                }

                await using (DbCommand command = CreateCommand(connection))
                {
                    command.CommandText = "CREATE INDEX IF NOT EXISTS index_qtype ON dns_logs (qtype);";
                    await command.ExecuteNonQueryAsync();
                }

                await using (DbCommand command = CreateCommand(connection))
                {
                    command.CommandText = "CREATE INDEX IF NOT EXISTS index_qclass ON dns_logs (qclass);";
                    await command.ExecuteNonQueryAsync();
                }

                await using (DbCommand command = CreateCommand(connection))
                {
                    command.CommandText = "CREATE INDEX IF NOT EXISTS index_timestamp_client_ip ON dns_logs (timestamp, client_ip);";
                    await command.ExecuteNonQueryAsync();
                }

                await using (DbCommand command = CreateCommand(connection))
                {
                    command.CommandText = "CREATE INDEX IF NOT EXISTS index_timestamp_qname ON dns_logs (timestamp, qname);";
                    await command.ExecuteNonQueryAsync();
                }

                await using (DbCommand command = CreateCommand(connection))
                {
                    command.CommandText = "CREATE INDEX IF NOT EXISTS index_client_qname ON dns_logs (client_ip, qname);";
                    await command.ExecuteNonQueryAsync();
                }

                await using (DbCommand command = CreateCommand(connection))
                {
                    command.CommandText = "CREATE INDEX IF NOT EXISTS index_query ON dns_logs (qname, qtype);";
                    await command.ExecuteNonQueryAsync();
                }

                await using (DbCommand command = CreateCommand(connection))
                {
                    command.CommandText = "CREATE INDEX IF NOT EXISTS index_all ON dns_logs (server, timestamp, client_ip, protocol, response_type, rcode, qname, qtype, qclass);";
                    await command.ExecuteNonQueryAsync();
                }
            }

            if (enableLogging)
            {
                if (!_enableLogging || (_maxQueueSize != maxQueueSize))
                    StartNewChannel(maxQueueSize);
            }
            else
            {
                StopChannel();
            }

            _enableLogging = enableLogging;
            _maxQueueSize = maxQueueSize;

            if ((_maxLogDays > 0) || (_maxLogRecords > 0))
                _cleanupTimer.Change(CLEAN_UP_TIMER_INITIAL_INTERVAL, Timeout.Infinite);
            else
                _cleanupTimer.Change(Timeout.Infinite, Timeout.Infinite);

            if (!jsonConfig.TryGetProperty("maxLogRecords", out _))
            {
                config = config.Replace("\"sqliteDbPath\"", "\"maxLogRecords\": 0,\r\n  \"useInMemoryDb\": false,\r\n  \"sqliteDbPath\"");

                await File.WriteAllTextAsync(Path.Combine(dnsServer.ApplicationFolder, "dnsApp.config"), config);
            }

            if (!jsonConfig.TryGetProperty("enableVacuum", out _))
            {
                config = config.Replace("\"useInMemoryDb\"", "\"enableVacuum\": false,\r\n  \"useInMemoryDb\"");

                await File.WriteAllTextAsync(Path.Combine(dnsServer.ApplicationFolder, "dnsApp.config"), config);
            }

            if (!jsonConfig.TryGetProperty("maxQueueSize", out _))
            {
                config = config.Replace("\"maxLogDays\"", "\"maxQueueSize\": 200000,\r\n  \"maxLogDays\"");

                await File.WriteAllTextAsync(Path.Combine(dnsServer.ApplicationFolder, "dnsApp.config"), config);
            }

            if (!jsonConfig.TryGetProperty("databaseType", out _))
            {
                config = config.Replace("\"useInMemoryDb\"", "\"databaseType\": \"sqlite\",\r\n  \"libsqlUrl\": \"\",\r\n  \"libsqlAuthToken\": \"\",\r\n  \"libsqlConnectionString\": \"\",\r\n  \"useInMemoryDb\"");

                await File.WriteAllTextAsync(Path.Combine(dnsServer.ApplicationFolder, "dnsApp.config"), config);
            }
        }

        public Task InsertLogAsync(DateTime timestamp, DnsDatagram request, IPEndPoint remoteEP, DnsTransportProtocol protocol, DnsDatagram response)
        {
            if (_enableLogging)
                _channelWriter?.TryWrite(new LogEntry(timestamp, request, remoteEP, protocol, response));

            return Task.CompletedTask;
        }

        public async Task<DnsLogPage> QueryLogsAsync(long pageNumber, int entriesPerPage, bool descendingOrder, DateTime? start, DateTime? end, IPAddress? clientIpAddress, DnsTransportProtocol? protocol, DnsServerResponseType? responseType, DnsResponseCode? rcode, string? qname, DnsResourceRecordType? qtype, DnsClass? qclass)
        {
            if (pageNumber == 0)
                pageNumber = 1;

            if (qname is not null)
                qname = qname.ToLowerInvariant();

            string whereClause = "server = @server AND ";

            if (start is not null)
                whereClause += "timestamp >= @start AND ";

            if (end is not null)
                whereClause += "timestamp <= @end AND ";

            if (clientIpAddress is not null)
                whereClause += "client_ip = @client_ip AND ";

            if (protocol is not null)
                whereClause += "protocol = @protocol AND ";

            if (responseType is not null)
                whereClause += "response_type = @response_type AND ";

            if (rcode is not null)
                whereClause += "rcode = @rcode AND ";

            if (qname is not null)
            {
                if (qname.Contains('*'))
                {
                    whereClause += "qname like @qname AND ";
                    qname = qname.Replace("*", "%");
                }
                else
                {
                    whereClause += "qname = @qname AND ";
                }
            }

            if (qtype is not null)
                whereClause += "qtype = @qtype AND ";

            if (qclass is not null)
                whereClause += "qclass = @qclass AND ";

            if (!string.IsNullOrEmpty(whereClause))
                whereClause = whereClause.Substring(0, whereClause.Length - 5);

            await using (DbConnection connection = CreateConnection())
            {
                await connection.OpenAsync();

                //find total entries
                long totalEntries;

                await using (DbCommand command = CreateCommand(connection))
                {
                    command.CommandText = "SELECT Count(*) FROM dns_logs" + (string.IsNullOrEmpty(whereClause) ? ";" : " WHERE " + whereClause + ";");

                    AddQueryParameters(command, start, end, clientIpAddress, protocol, responseType, rcode, qname, qtype, qclass);

                    totalEntries = Convert.ToInt64(await command.ExecuteScalarAsync());
                }

                long totalPages = (totalEntries / entriesPerPage) + (totalEntries % entriesPerPage > 0 ? 1 : 0);

                if (totalPages < 1)
                    pageNumber = 1;
                else if ((pageNumber > totalPages) || (pageNumber < 0))
                    pageNumber = totalPages;

                long offset = (pageNumber - 1) * entriesPerPage;

                List<DnsLogEntry> entries = new List<DnsLogEntry>(entriesPerPage);

                await using (DbCommand command = CreateCommand(connection))
                {
                    command.CommandText = @"
SELECT
    dlid,
    timestamp,
    client_ip,
    protocol,
    response_type,
    response_rtt,
    rcode,
    qname,
    qtype,
    qclass,
    answer
FROM
    dns_logs
" + (string.IsNullOrEmpty(whereClause) ? "" : "WHERE " + whereClause) + @"
ORDER BY dlid" + (descendingOrder ? " DESC" : "") + @"
LIMIT @limit OFFSET @offset";

                    AddParameter(command, "@limit", DbType.Int32, entriesPerPage);
                    AddParameter(command, "@offset", DbType.Int64, offset);

                    AddQueryParameters(command, start, end, clientIpAddress, protocol, responseType, rcode, qname, qtype, qclass);

                    long rowNumber = descendingOrder ? totalEntries - offset : offset + 1;

                    await using (DbDataReader reader = await command.ExecuteReaderAsync())
                    {
                        while (await reader.ReadAsync())
                        {
                            double? responseRtt;

                            if (reader.IsDBNull(5))
                                responseRtt = null;
                            else
                                responseRtt = reader.GetDouble(5);

                            DnsQuestionRecord? question;

                            if (reader.IsDBNull(7))
                                question = null;
                            else
                                question = new DnsQuestionRecord(reader.GetString(7), (DnsResourceRecordType)reader.GetInt32(8), (DnsClass)reader.GetInt32(9), false);

                            string? answer;

                            if (reader.IsDBNull(10))
                                answer = null;
                            else
                                answer = reader.GetString(10);

                            entries.Add(new DnsLogEntry(rowNumber, DateTime.ParseExact(reader.GetString(1), TIMESTAMP_FORMAT, CultureInfo.InvariantCulture), IPAddress.Parse(reader.GetString(2)), (DnsTransportProtocol)reader.GetByte(3), (DnsServerResponseType)reader.GetByte(4), responseRtt, (DnsResponseCode)reader.GetByte(6), question, answer));

                            if (descendingOrder)
                                rowNumber--;
                            else
                                rowNumber++;
                        }
                    }
                }

                return new DnsLogPage(pageNumber, totalPages, totalEntries, entries);
            }
        }

        #endregion

        #region private

        private void AddQueryParameters(DbCommand command, DateTime? start, DateTime? end, IPAddress? clientIpAddress, DnsTransportProtocol? protocol, DnsServerResponseType? responseType, DnsResponseCode? rcode, string? qname, DnsResourceRecordType? qtype, DnsClass? qclass)
        {
            AddParameter(command, "@server", DbType.String, _dnsServer?.ServerDomain ?? (object)DBNull.Value);

            if (start is not null)
                AddParameter(command, "@start", DbType.String, start.Value.ToString(TIMESTAMP_FORMAT, CultureInfo.InvariantCulture));

            if (end is not null)
                AddParameter(command, "@end", DbType.String, end.Value.ToString(TIMESTAMP_FORMAT, CultureInfo.InvariantCulture));

            if (clientIpAddress is not null)
                AddParameter(command, "@client_ip", DbType.String, clientIpAddress.ToString());

            if (protocol is not null)
                AddParameter(command, "@protocol", DbType.Int32, (byte)protocol);

            if (responseType is not null)
                AddParameter(command, "@response_type", DbType.Int32, (byte)responseType);

            if (rcode is not null)
                AddParameter(command, "@rcode", DbType.Int32, (byte)rcode);

            if (qname is not null)
                AddParameter(command, "@qname", DbType.String, qname);

            if (qtype is not null)
                AddParameter(command, "@qtype", DbType.Int32, (ushort)qtype);

            if (qclass is not null)
                AddParameter(command, "@qclass", DbType.Int32, (ushort)qclass);
        }

        #endregion

        #region properties

        public string Description
        { get { return "Logs all incoming DNS requests and their responses in a SQLite or libSQL (Turso) database that can be queried from the DNS Server web console."; } }

        #endregion

        enum DatabaseEngine
        {
            Sqlite,
            LibSQL
        }

        readonly struct LogEntry
        {
            #region variables

            public readonly DateTime Timestamp;
            public readonly DnsDatagram Request;
            public readonly IPEndPoint RemoteEP;
            public readonly DnsTransportProtocol Protocol;
            public readonly DnsDatagram Response;

            #endregion

            #region constructor

            public LogEntry(DateTime timestamp, DnsDatagram request, IPEndPoint remoteEP, DnsTransportProtocol protocol, DnsDatagram response)
            {
                Timestamp = timestamp;
                Request = request;
                RemoteEP = remoteEP;
                Protocol = protocol;
                Response = response;
            }

            #endregion
        }
    }
}
