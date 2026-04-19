// <copyright file="PeopleHubClient.cs" company="Den Delimarsky">
// Developed by Den Delimarsky.
// Den Delimarsky licenses this file to you under the MIT license.
// See the LICENSE file in the project root for more information.
// </copyright>

using System;
using System.Net.Http;
using System.Text.Json;
using System.Threading;
using System.Threading.Tasks;
using Den.Dev.Conch.Endpoints;
using Den.Dev.Conch.Models.People;

namespace Den.Dev.Conch.Api
{
    /// <summary>
    /// Client for the Xbox Live PeopleHub service. Provides profile and people lookups that
    /// resolve Xbox Live identifiers (such as XUIDs) from gamertags for an authenticated user.
    /// </summary>
    public class PeopleHubClient
    {
        private static readonly JsonSerializerOptions JsonOptions = new()
        {
            PropertyNameCaseInsensitive = true,
        };

        private readonly HttpClient client;

        /// <summary>
        /// Initializes a new instance of the <see cref="PeopleHubClient"/> class.
        /// </summary>
        /// <param name="httpClient">Optional HttpClient instance to use. If not provided, a new instance will be created.</param>
        public PeopleHubClient(HttpClient? httpClient = null)
        {
            this.client = httpClient ?? new HttpClient();
        }

        /// <summary>
        /// Searches the PeopleHub service for Xbox Live users whose gamertag matches the supplied query.
        /// </summary>
        /// <param name="gamertag">The gamertag (legacy or modern) to search for.</param>
        /// <param name="xblToken">The fully-formed XBL3.0 authorization token (e.g. produced by <c>XboxAuthenticationClient.GetXboxLiveV3Token</c>).</param>
        /// <param name="maxItems">The maximum number of matches to return. Defaults to 25.</param>
        /// <param name="acceptLanguage">The value to use for the Accept-Language header. Defaults to "en-us".</param>
        /// <param name="cancellationToken">Cancellation token for the operation.</param>
        /// <returns>If successful, returns an instance of <see cref="PeopleHubSearchResponse"/> containing the matching users. Otherwise, returns null.</returns>
        public async Task<PeopleHubSearchResponse?> SearchAsync(string gamertag, string xblToken, int maxItems = 25, string acceptLanguage = "en-us", CancellationToken cancellationToken = default)
        {
            var encodedGamertag = Uri.EscapeDataString(gamertag);
            var url = $"{XboxEndpoints.XboxLivePeopleHubSearch}?q={encodedGamertag}&maxItems={maxItems}";

            var request = new HttpRequestMessage()
            {
                RequestUri = new Uri(url),
                Method = HttpMethod.Get,
            };

            request.Headers.Add("x-xbl-contract-version", "3");
            request.Headers.Add("Authorization", xblToken);
            request.Headers.Add("Accept-Language", acceptLanguage);

            var response = await this.client.SendAsync(request, cancellationToken);
            var responseData = await response.Content.ReadAsStringAsync(cancellationToken);

            return response.IsSuccessStatusCode
                ? JsonSerializer.Deserialize<PeopleHubSearchResponse>(responseData, JsonOptions)
                : null;
        }
    }
}
